//! `evapod status`: asks the running process and puts its answer into words.

use std::{collections::BTreeSet, fmt::Write, net::IpAddr, path::Path, time::Duration};

use anyhow::ensure;
use evapod_core::{
    certs::CertificateState,
    cloudflared::reach::Reach,
    config::{self, Config, ConnectorConfig, EvapodConfig},
    connector::{AWAY, MOVING, Status},
    state::now,
    status::{self, AgentReport, CloudflareReport, GatewayReport, Health, Link, Report, plain},
};
use tokio::{net::lookup_host, time::timeout};

const LOOKUP: Duration = Duration::from_secs(3);

/// An error when nothing answers or the agent is not connected, so that a script can tell.
pub async fn show(file: &Path, as_json: bool) -> anyhow::Result<()> {
    let config = config::load_either(file)?;
    let (socket, secret) = match &config {
        Config::Gateway(config) => (&config.status_socket, &config.secret_key_file),
        Config::Agent(config) => match &config.connector {
            ConnectorConfig::Evapod(config) => (&config.status_socket, &config.secret_key_file),
            ConnectorConfig::Cloudflare(config) => (&config.status_socket, &config.token_file),
        },
    };
    let report = status::ask(&status::socket(socket.as_deref(), secret)).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", in_words(&report, now()));
        if let Config::Agent(config) = &config
            && let ConnectorConfig::Evapod(config) = &config.connector
        {
            print!("{}", where_names_point(config).await);
        }
    }
    let state = match &report {
        Report::Gateway(_) => Status::Connected,
        Report::Agent(report) => report.health.state,
        Report::Cloudflare(report) => report.health.state,
    };
    ensure!(state == Status::Connected, "not connected");
    Ok(())
}

fn in_words(report: &Report, now: u64) -> String {
    let mut text = String::new();
    // Writing to a string cannot fail.
    let _ = match report {
        Report::Gateway(report) => gateway(&mut text, report, now),
        Report::Agent(report) => agent(&mut text, report, now),
        Report::Cloudflare(report) => cloudflare(&mut text, report, now),
    };
    // Reasons for a problem can be in the words of somebody else.
    text.lines().map(|line| plain(line) + "\n").collect()
}

fn gateway(text: &mut String, report: &GatewayReport, now: u64) -> std::fmt::Result {
    let time = duration(now, report.since);
    writeln!(text, "The gateway has been running for {time}.")?;
    writeln!(text, "Its key: {}", report.key)?;
    writeln!(text, "Visitor connections now: {}", report.visitors)?;
    if let Some(relay) = &report.relay {
        writeln!(text, "\n{}", relay.hostname)?;
        writeln!(text, "  the relay for agents whose network blocks UDP")?;
        certificate(text, &relay.certificate, relay.caa.as_deref(), now)?;
    }
    if report.agents.is_empty() {
        writeln!(text, "\nNobody may serve anything yet.")?;
    }
    for agent in &report.agents {
        writeln!(text, "\n{}", agent.hostnames.join(", "))?;
        writeln!(text, "  agent {}", agent.key)?;
        links(text, &agent.links)?;
        if agent.runs > 1 {
            writeln!(
                text,
                "  This key is connected from {} runs of an agent. A restart looks like this for a \
                 moment, a stolen key too.",
                agent.runs
            )?;
        }
    }
    Ok(())
}

fn agent(text: &mut String, report: &AgentReport, now: u64) -> std::fmt::Result {
    health(text, "The agent is", &report.health, now)?;
    writeln!(text, "The gateway's key: {}", report.gateway)?;
    links(text, &report.links)?;
    let count = report.visitors;
    writeln!(
        text,
        "Visitor connections: {} now, {} since the start, {} of them post-quantum",
        count.now, count.since_start, count.post_quantum
    )?;
    let limits = [
        ("to", report.bandwidth.to_visitors_mbit),
        ("from", report.bandwidth.from_visitors_mbit),
    ];
    for (direction, limit) in limits {
        if let Some(limit) = limit {
            writeln!(text, "Bandwidth limit {direction} visitors: {limit} Mbit/s")?;
        }
    }
    for site in &report.sites {
        writeln!(text, "\n{}", site.hostname)?;
        let served = match site.served {
            true => "the gateway sends its visitors here",
            false => "the gateway does not send its visitors here",
        };
        writeln!(text, "  {served}")?;
        certificate(text, &site.certificate, site.caa.as_deref(), now)?;
    }
    Ok(())
}

fn certificate(
    text: &mut String,
    state: &CertificateState,
    caa: Option<&str>,
    now: u64,
) -> std::fmt::Result {
    writeln!(text, "  certificate: {}", certificate_state(state, now))?;
    if let Some(caa) = caa {
        writeln!(
            text,
            "  This DNS record lets only this evapod get a certificate for the name, at every authority \
             that honours it:\n    {caa}"
        )?;
    }
    Ok(())
}

fn certificate_state(state: &CertificateState, now: u64) -> String {
    match state {
        CertificateState::Files => "from files".into(),
        CertificateState::Ordered => "not there yet".into(),
        CertificateState::Issued { until, problem } => {
            let left = format!("valid for another {}", duration(*until, now));
            match problem {
                None => format!("{left}, and renewed by itself"),
                Some(problem) => format!("{left}, but the last try to renew it failed: {problem}"),
            }
        }
        CertificateState::Problem(problem) => {
            format!("none yet; evapod tries again by itself: {problem}")
        }
    }
}

fn cloudflare(text: &mut String, report: &CloudflareReport, now: u64) -> std::fmt::Result {
    health(text, "cloudflared is", &report.health, now)?;
    writeln!(
        text,
        "Version {}, connections to Cloudflare: {}, started so far: {}",
        report.version, report.connections, report.starts
    )?;
    writeln!(text, "Requests since the start: {}", report.requests)?;
    writeln!(
        text,
        "Visitors' encryption ends at Cloudflare, which can read and change what passes."
    )?;
    writeln!(
        text,
        "\nThe tunnel's settings at Cloudflare need an entry for each site, all with this service:\n  {}",
        report.service
    )?;
    for site in &report.sites {
        let reach = match &site.reach {
            Reach::Unknown => "nobody has looked yet whether visitors arrive here".into(),
            Reach::Here => "visitors arrive here".into(),
            Reach::No(why) => format!("visitors do NOT arrive here: {why}"),
        };
        writeln!(text, "\n{}\n  {reach}", site.hostname)?;
    }
    Ok(())
}

fn health(text: &mut String, who: &str, health: &Health, now: u64) -> std::fmt::Result {
    let is = match health.state {
        Status::Connected => "connected",
        Status::Connecting | Status::Waiting => "NOT connected",
    };
    writeln!(text, "{who} {is}, for {}.", duration(now, health.since))?;
    if let Some(problem) = &health.problem {
        writeln!(text, "The last problem: {problem}")?;
    }
    if health.state != Status::Connected && now.saturating_sub(health.since) >= AWAY.as_secs() {
        writeln!(
            text,
            "If it stays like this, you can move to the other connector: {MOVING}"
        )?;
    }
    Ok(())
}

/// Those that are the same take one line.
fn links(text: &mut String, links: &[Link]) -> std::fmt::Result {
    if links.is_empty() {
        return writeln!(text, "  no connection");
    }
    let mut shown: Vec<(&Link, usize)> = Vec::new();
    for link in links {
        match shown.iter_mut().find(|(other, _)| *other == link) {
            Some((_, count)) => *count += 1,
            None => shown.push((link, 1)),
        }
    }
    for (link, count) in shown {
        let connections = if count == 1 {
            "connection"
        } else {
            "connections"
        };
        let way = link.way.as_deref().unwrap_or("looking for a way");
        let kind = if link.post_quantum {
            "post-quantum"
        } else {
            "NOT post-quantum"
        };
        let group = link.key_exchange.as_deref().unwrap_or("unknown");
        writeln!(
            text,
            "  {count} {connections}, {way}; {kind} key exchange ({group})"
        )?;
    }
    Ok(())
}

fn duration(now: u64, since: u64) -> String {
    let seconds = now.saturating_sub(since);
    let (minutes, hours, days) = (seconds / 60, seconds / 3600, seconds / 86400);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds} s"),
        (0, 0, _) => format!("{minutes} min"),
        (0, ..) => format!("{hours} h {} min", minutes % 60),
        _ => format!("{days} d {} h", hours % 24),
    }
}

/// Compares the DNS records of the sites with those of the gateway. Visitors come only when they
/// agree, and nothing else in the report would show it.
pub async fn where_names_point(config: &EvapodConfig) -> String {
    let relay = config.gateway.relay_url.as_ref();
    let relay = relay.and_then(|url| Some(format!("{}:443", url.host()?)));
    let mut gateway = BTreeSet::new();
    for name in config.gateway.addresses.iter().chain(&relay) {
        gateway.extend(addresses(name).await);
    }
    let mut text = "\nDNS, as this machine sees it:\n".to_owned();
    for site in &config.sites {
        let site_addresses = addresses(&format!("{}:443", site.hostname)).await;
        text += &format!(
            "  {} {}\n",
            site.hostname,
            compare(&site_addresses, &gateway)
        );
    }
    text
}

fn compare(site: &BTreeSet<IpAddr>, gateway: &BTreeSet<IpAddr>) -> String {
    let list = |addresses: &BTreeSet<IpAddr>| {
        let all: Vec<_> = addresses.iter().map(ToString::to_string).collect();
        all.join(", ")
    };
    if site.is_empty() {
        "points nowhere; it needs a record with the gateway's address".into()
    } else if gateway.is_empty() {
        format!("points to {}; the gateway's address is unknown", list(site))
    } else if site.is_subset(gateway) {
        "points to the gateway".into()
    } else {
        format!(
            "points to {}, but the gateway is at {}",
            list(site),
            list(gateway)
        )
    }
}

async fn addresses(name: &str) -> BTreeSet<IpAddr> {
    match timeout(LOOKUP, lookup_host(name)).await {
        Ok(Ok(found)) => found.map(|address| address.ip().to_canonical()).collect(),
        _ => BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use evapod_core::{
        config::BandwidthConfig,
        status::{CloudflareSite, RelayReport, ServingAgent, SiteReport, VisitorCounts},
    };

    use super::*;

    const KEY: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

    fn link() -> Link {
        Link {
            way: Some("direct, 192.0.2.1:443".into()),
            key_exchange: Some("X25519MLKEM768".into()),
            post_quantum: true,
        }
    }

    #[test]
    fn an_agent_in_words() {
        let report = Report::Agent(AgentReport {
            health: Health {
                state: Status::Waiting,
                since: 100,
                problem: Some("cannot reach the gateway in time".into()),
            },
            gateway: KEY.parse().unwrap(),
            links: vec![],
            sites: vec![SiteReport {
                hostname: "app.example.com".into(),
                served: false,
                certificate: CertificateState::Issued {
                    until: 100 + 2 * 3600 + 60 + 86400 * 30,
                    problem: None,
                },
                caa: Some("app.example.com. CAA 0 issue \"ca.example\"".into()),
            }],
            visitors: VisitorCounts::default(),
            bandwidth: BandwidthConfig {
                to_visitors_mbit: std::num::NonZeroU32::new(20),
                from_visitors_mbit: None,
            },
        });
        let text = in_words(&report, 100 + 2 * 3600 + 60);
        for part in [
            "The agent is NOT connected, for 2 h 1 min.\n",
            "The last problem: cannot reach the gateway in time\n",
            "  no connection\n",
            "Bandwidth limit to visitors: 20 Mbit/s\n",
            "  the gateway does not send its visitors here\n",
            "  certificate: valid for another 30 d 0 h, and renewed by itself\n",
            "\n    app.example.com. CAA 0 issue \"ca.example\"\n",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
    }

    #[test]
    fn cloudflare_in_words() {
        let mut report = CloudflareReport {
            health: Health {
                state: Status::Waiting,
                since: 100,
                problem: Some("Unauthorized".into()),
            },
            version: "2026.5.0".into(),
            starts: 2,
            connections: 0,
            service: "http://127.0.0.1:2001".into(),
            sites: vec![CloudflareSite {
                hostname: "app.example.com".into(),
                reach: Reach::No("the name has no address in the DNS".into()),
            }],
            requests: 7,
        };
        let text = in_words(&Report::Cloudflare(report.clone()), 100 + 61);
        for part in [
            "cloudflared is NOT connected, for 1 min",
            "The last problem: Unauthorized\n",
            MOVING,
            "with this service:\n  http://127.0.0.1:2001\n",
            "\napp.example.com\n  visitors do NOT arrive here: the name has no address in the DNS\n",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
        // A short break is no reason to move.
        report.health.since = 150;
        assert!(!in_words(&Report::Cloudflare(report), 100 + 61).contains(MOVING));
    }

    #[test]
    fn a_failed_renewal_does_not_hide_that_the_certificate_is_valid() {
        let problem = Some("the authority took too long".into());
        let state = CertificateState::Issued {
            until: 7200,
            problem,
        };
        let text = certificate_state(&state, 0);
        assert_eq!(
            text,
            "valid for another 2 h 0 min, but the last try to renew it failed: the authority took \
             too long"
        );
    }

    #[test]
    fn equal_connections_take_one_line() {
        let over_relay = Link {
            way: Some("over the relay https://relay.example.com/".into()),
            ..link()
        };
        let report = Report::Gateway(GatewayReport {
            key: KEY.parse().unwrap(),
            since: 0,
            visitors: 7,
            relay: Some(RelayReport {
                hostname: "gateway.example.com".into(),
                certificate: CertificateState::Problem("it points nowhere".into()),
                caa: Some("gateway.example.com. CAA 0 issue \"ca.example\"".into()),
            }),
            agents: vec![ServingAgent {
                key: KEY.parse().unwrap(),
                hostnames: vec!["a.example".into(), "b.example".into()],
                links: vec![link(), over_relay, link()],
                runs: 2,
            }],
        });
        let text = in_words(&report, 59);
        for part in [
            "for 59 s.\n",
            "\ngateway.example.com\n  the relay for agents whose network blocks UDP\n",
            "  certificate: none yet; evapod tries again by itself: it points nowhere\n",
            "\n    gateway.example.com. CAA 0 issue \"ca.example\"\n",
            "\na.example, b.example\n",
            "  2 connections, direct, 192.0.2.1:443; post-quantum key exchange (X25519MLKEM768)\n",
            "  1 connection, over the relay",
            "a stolen key too",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
    }

    #[test]
    fn dns_is_right_only_when_every_address_is_the_gateway() {
        let set = |list: &[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect();
        let gateway = set(&["192.0.2.1", "2001:db8::1"]);
        assert_eq!(
            compare(&set(&["192.0.2.1"]), &gateway),
            "points to the gateway"
        );
        let half = compare(&set(&["192.0.2.1", "192.0.2.9"]), &gateway);
        assert!(half.contains("but the gateway is at"), "{half}");
        assert!(compare(&set(&[]), &gateway).starts_with("points nowhere"));
        assert!(compare(&set(&["192.0.2.1"]), &set(&[])).contains("unknown"));
    }
}
