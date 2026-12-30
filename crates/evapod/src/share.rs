//! `evapod share`: an agent for one local port, with an address from the gateway, and with words
//! instead of a log.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use evapod_core::{
    certs::CertificateState,
    config::{self, AgentConfig, CertificateConfig, ConnectorConfig, EvapodConfig, IngressConfig},
    connector::{Status, Stop},
    ingress::Ingress,
    join,
    link::{LinkKey, Shared},
    reload::Reload,
    status::{self, AgentReport, Report},
};
use tokio::{net::TcpStream, time::timeout};

use crate::Signals;

/// How often it looks for something new to say.
const LOOK: Duration = Duration::from_millis(250);
const ORIGIN_CONNECT: Duration = Duration::from_secs(1);

/// Without `public`, a visitor needs the link, and it is a new one each time. It ends after `hours`.
pub async fn share(
    what: &str,
    code: Option<&str>,
    folder: Option<PathBuf>,
    public: bool,
    hours: u32,
) -> anyhow::Result<()> {
    let origin = origin(what)?;
    let folder = folder.map_or_else(default_folder, Ok)?;
    match (code, folder.exists()) {
        (Some(code), false) => {
            create_parent(&folder)?;
            join::set_up(code, &origin, &folder, None).await?;
        }
        (Some(_), true) => bail!(
            "{} holds an address already; leave out --code to use it. For another one, move the \
             folder away first",
            folder.display()
        ),
        (None, true) => {}
        (None, false) => bail!(
            "this machine has no address yet. Ask the owner of the gateway for a code from \
             `evapod gateway invite --share`, and add --code <code> this one time"
        ),
    }

    let file = folder.join("agent.toml");
    let AgentConfig {
        connector: ConnectorConfig::Evapod(mut config),
    } = config::load(&file)?
    else {
        bail!("{} is not for the evapod connector", file.display());
    };
    for site in &mut config.sites {
        site.rules = vec![IngressConfig {
            path: "/".into(),
            origin: origin.clone(),
        }];
        site.shared = Some(match public {
            true => Shared::Public,
            false => Shared::WithLink(LinkKey::generate()?),
        });
    }
    // Two at once would take turns with the visitors.
    let socket = status::socket(config.status_socket.as_deref(), &config.secret_key_file);
    ensure!(
        status::ask(&socket).await.is_err(),
        "something is shared from {} already; stop that first",
        folder.display()
    );
    if !answers(&origin).await {
        eprintln!("Nothing answers at {origin} yet. Visitors get an error until it does.");
    }

    // A forgotten one would stay open to everybody who has ever got the link.
    let time = Duration::from_secs(60 * 60) * hours;
    let telling = timeout(time, tell(socket, config.clone(), origin, public, hours));
    let connector = ConnectorConfig::Evapod(config);
    let stop = Stop::default();
    let mut signals = Signals::new()?;
    // Then the page shall be gone, and nobody waits for a visitor.
    let until_it_ends = async {
        tokio::select! {
            result = signals.next() => result?,
            _ = telling => eprintln!("The time is up."),
        }
        stop.at_once();
        anyhow::Ok(())
    };
    let ended = crate::run_until(
        AgentConfig { connector },
        &stop,
        Reload::never(),
        until_it_ends,
    )
    .await;
    ended.with_context(|| {
        format!(
            "not shared any more. If the gateway took this address back, move {} away and ask for \
             a new code",
            folder.display()
        )
    })?;
    eprintln!("\nNot shared any more.");
    Ok(())
}

/// A bare port means this machine. `localhost` and not an address, because development servers
/// listen on the IPv4 one, on the IPv6 one, or on both.
fn origin(what: &str) -> anyhow::Result<String> {
    let origin = if what.bytes().all(|byte| byte.is_ascii_digit()) {
        let port: std::num::NonZeroU16 = what
            .parse()
            .with_context(|| format!("{what:?} is not a port"))?;
        format!("http://localhost:{port}")
    } else {
        what.to_owned()
    };
    // Finds a mistake before anything is written or asked.
    Ingress::new(&[IngressConfig {
        path: "/".into(),
        origin: origin.clone(),
    }])?;
    Ok(origin)
}

fn default_folder() -> anyhow::Result<PathBuf> {
    let home = std::env::home_dir().context("cannot find your home folder; name a --folder")?;
    Ok(home.join(".evapod").join("share"))
}

fn create_parent(folder: &Path) -> anyhow::Result<()> {
    let Some(parent) = folder.parent().filter(|path| !path.as_os_str().is_empty()) else {
        return Ok(());
    };
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(parent)
        .with_context(|| format!("cannot create {}", parent.display()))
}

async fn answers(origin: &str) -> bool {
    let address = origin.trim_start_matches("http://").trim_end_matches('/');
    let address = match address.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_ok() => address.to_owned(),
        _ => format!("{address}:80"),
    };
    matches!(
        timeout(ORIGIN_CONNECT, TcpStream::connect(address)).await,
        Ok(Ok(_))
    )
}

/// Where sharing stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    Connecting(Option<String>),
    NotServed,
    Certificate,
    NoCertificate(String),
    Ready,
}

fn stage(report: &AgentReport) -> Stage {
    if report.health.state != Status::Connected {
        return Stage::Connecting(report.health.problem.clone());
    }
    if report.sites.iter().any(|site| !site.served) {
        return Stage::NotServed;
    }
    for site in &report.sites {
        match &site.certificate {
            CertificateState::Files { .. } | CertificateState::Issued { .. } => {}
            CertificateState::Ordered => return Stage::Certificate,
            CertificateState::Problem(problem) => return Stage::NoCertificate(problem.clone()),
        }
    }
    Stage::Ready
}

/// Says every change once. Only the link goes to standard output.
async fn tell(socket: PathBuf, config: EvapodConfig, origin: String, public: bool, hours: u32) {
    let mut last = None;
    let mut was_ready = false;
    loop {
        tokio::time::sleep(LOOK).await;
        // Nothing answers in the first moment, and then this process does.
        let Ok(Report::Agent(report)) = status::ask(&socket).await else {
            continue;
        };
        let now = stage(&report);
        if last.as_ref() == Some(&now) {
            continue;
        }
        match &now {
            Stage::Connecting(None) => eprintln!("Connecting to the gateway ..."),
            Stage::Connecting(Some(problem)) => eprintln!("Not connected, trying again: {problem}"),
            Stage::NotServed => eprintln!("The gateway does not send the visitors here."),
            Stage::Certificate => eprintln!("Waiting for the certificate ..."),
            Stage::NoCertificate(problem) => {
                eprintln!("No certificate yet, trying again later: {problem}");
                eprint!("{}", crate::status::where_names_point(&config).await.0);
            }
            Stage::Ready if was_ready => eprintln!("Shared again."),
            Stage::Ready => {
                for site in &config.sites {
                    let path = match &site.shared {
                        Some(Shared::WithLink(key)) => key.path(),
                        _ => "/".into(),
                    };
                    println!("https://{}{path}", site.hostname);
                }
                let who = match public {
                    false => "Whoever has this link",
                    true => "Everybody, also strangers who find the address,",
                };
                eprintln!(
                    "{who} can use everything that {origin} offers, until you press Ctrl-C, but for \
                     {hours} hours at most."
                );
                if config
                    .sites
                    .iter()
                    .any(|site| is_for_tests(&site.certificate))
                {
                    eprintln!(
                        "Browsers warn about it: the certificate is from the directory for tests."
                    );
                }
                was_ready = true;
            }
        }
        last = Some(now);
    }
}

fn is_for_tests(certificate: &CertificateConfig) -> bool {
    matches!(certificate, CertificateConfig::Acme(acme) if acme.directory_url == config::LETS_ENCRYPT_STAGING)
}

#[cfg(test)]
mod tests {
    use evapod_core::{
        config::BandwidthConfig,
        status::{Health, SiteReport, VisitorCounts},
    };

    use super::*;

    #[test]
    fn a_port_or_a_web_server_can_be_shared() {
        assert_eq!(origin("3000").unwrap(), "http://localhost:3000");
        assert_eq!(origin("http://10.0.0.2:80").unwrap(), "http://10.0.0.2:80");
        for wrong in [
            "",
            "0",
            "65536",
            "localhost:3000",
            "https://a",
            "http://a/b",
        ] {
            assert!(origin(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn it_is_ready_only_when_visitors_can_come() {
        let mut report = AgentReport {
            health: Health {
                state: Status::Connecting,
                since: 0,
                problem: None,
                refused_change: None,
            },
            gateway: evapod_core::transport::SecretKey::generate().public(),
            links: vec![],
            sites: vec![SiteReport {
                hostname: "a.example".into(),
                served: false,
                certificate: CertificateState::Ordered,
                caa: None,
                origins_down: vec![],
            }],
            visitors: VisitorCounts::default(),
            bandwidth: BandwidthConfig::default(),
            leaves_after: None,
        };
        assert_eq!(stage(&report), Stage::Connecting(None));
        report.health.state = Status::Connected;
        assert_eq!(stage(&report), Stage::NotServed);
        report.sites[0].served = true;
        assert_eq!(stage(&report), Stage::Certificate);
        report.sites[0].certificate = CertificateState::Problem("x".into());
        assert_eq!(stage(&report), Stage::NoCertificate("x".into()));
        report.sites[0].certificate = CertificateState::Issued {
            until: 1,
            late_at: 1,
            problem: Some("not renewed".into()),
        };
        assert_eq!(stage(&report), Stage::Ready);
    }
}
