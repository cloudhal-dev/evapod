//! How a new agent gets its rights: the gateway's owner makes a code, and the agent's owner uses it.
//!
//! The code holds the gateway's public key, its addresses, and a secret key made for this one
//! purpose. The new agent dials with that key and names its own public key. So the gateway proves
//! who it is, the code works over the relay like any other key, and the agent's secret never leaves
//! its machine. The gateway keeps only the public half of the key in the code.

use std::{fmt, fs, path::Path, str::FromStr, time::Duration};

use anyhow::{Context, bail, ensure};
use data_encoding::BASE64URL_NOPAD;
use rustls::pki_types::DnsName;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::{
    config::{
        AllowedAgent, GatewayConfig, IngressConfig, LETS_ENCRYPT_STAGING, TransportSettings,
        has_port,
    },
    files,
    gateway::AllowList,
    ingress::Ingress,
    keys,
    state::{Invitation, State, now},
    transport::{Closed, Endpoint, PeerKey, Relay, RelayUrl, SecretKey, resolve},
    wire::{self, Join, Joined, close},
};

/// How long a code can be used.
pub const VALID: Duration = Duration::from_secs(10 * 60);
const ANSWER: Duration = Duration::from_secs(20);
const PREFIX: &str = "evapod1-";

/// What the owner of the gateway gives to the owner of the agent. It is a secret until it is used.
pub struct Code {
    key: SecretKey,
    gateway: PeerKey,
    details: Details,
}

#[derive(Serialize, Deserialize)]
struct Details {
    #[serde(rename = "a")]
    addresses: Vec<String>,
    #[serde(rename = "r", skip_serializing_if = "Option::is_none")]
    relay_url: Option<RelayUrl>,
    #[serde(rename = "n")]
    hostnames: Vec<String>,
}

impl Code {
    pub fn hostnames(&self) -> &[String] {
        &self.details.hostnames
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = Vec::new();
        bytes.extend(self.key.to_bytes());
        bytes.extend(self.gateway.to_bytes());
        bytes.extend(serde_json::to_vec(&self.details).map_err(|_| fmt::Error)?);
        write!(f, "{PREFIX}{}", BASE64URL_NOPAD.encode(&bytes))
    }
}

impl FromStr for Code {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        let read = || {
            let bytes = text.trim().strip_prefix(PREFIX)?;
            let bytes = BASE64URL_NOPAD.decode(bytes.as_bytes()).ok()?;
            let (key, bytes) = bytes.split_first_chunk()?;
            let (gateway, details) = bytes.split_first_chunk()?;
            let details: Details = serde_json::from_slice(details).ok()?;
            // The names go into a file and onto the screen, and the code is from somebody else.
            let is_name = |name: &String| DnsName::try_from(name.as_str()).is_ok();
            details.hostnames.iter().all(is_name).then_some(())?;
            Some(Self {
                key: SecretKey::from_bytes(key),
                gateway: PeerKey::from_bytes(gateway)?,
                details,
            })
        };
        // Without repeating it: it is a secret.
        read().context("this is not a complete code from `evapod gateway invite`")
    }
}

/// Makes a code for these host names. The gateway does not have to run yet.
pub fn invite(config: &GatewayConfig, hostnames: Vec<String>) -> anyhow::Result<Code> {
    hostnames.iter().try_for_each(|name| is_host_name(name))?;
    invite_with(config, SecretKey::generate(), hostnames)
}

/// People also paste the address from their browser.
fn is_host_name(text: &str) -> anyhow::Result<()> {
    // Not repeated: before the @ there can be a password.
    ensure!(
        !text.contains('@'),
        "an address with an @ is not a host name, such as app.example.com"
    );
    let schemes = ["https://", "http://"];
    let name = schemes.iter().find_map(|scheme| text.strip_prefix(scheme));
    let name = name.unwrap_or(text).split(['/', ':', '?', '#']).next();
    let name = name
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let is_name = DnsName::try_from(name.as_str()).is_ok();
    if is_name && text == name {
        return Ok(());
    }
    ensure!(
        is_name && name.contains('.'),
        "{text:?} is not a host name, such as app.example.com"
    );
    bail!("{text:?} is not only a host name in lower case; name it as {name}")
}

/// Makes a code for `evapod share`, with a new random name below the gateway's `share_domain`.
///
/// The name keeps out nobody who looks for it: certificates are public, and the names in them too.
pub fn invite_to_share(config: &GatewayConfig) -> anyhow::Result<Code> {
    let domain = config.join.as_ref().and_then(|j| j.share_domain.as_ref());
    let domain = domain.context(
        "the configuration has no share_domain in its [join] section, so there are no names to share",
    )?;
    let key = SecretKey::generate();
    // The key is as random as a name has to be, and with 60 bits no two are the same.
    let random = &key.public().to_string()[..15];
    let hostname = format!("{random}.{domain}");
    ensure!(
        [domain, &hostname]
            .iter()
            .all(|name| is_host_name(name).is_ok()),
        "the share_domain {domain:?} is not a host name in lower case"
    );
    invite_with(config, key, vec![hostname])
}

fn invite_with(
    config: &GatewayConfig,
    key: SecretKey,
    hostnames: Vec<String>,
) -> anyhow::Result<Code> {
    let join = config
        .join
        .as_ref()
        .context("the configuration has no [join] section, so nobody can be invited")?;
    ensure!(!hostnames.is_empty(), "name at least one host name");
    let state = State::open(&join.state_dir)?;
    let mut agents = config.agents.clone();
    agents.extend(state.load()?.agents);
    AllowList::new(&agents)?;
    agents.push(AllowedAgent {
        key: key.public(),
        hostnames: hostnames.clone(),
    });
    AllowList::new(&agents).context("cannot invite; revoke the other agent first if it is gone")?;
    let invitation = Invitation {
        hostnames: hostnames.clone(),
        until: now() + VALID.as_secs(),
    };
    let gateway = keys::load(&config.secret_key_file)?.public();
    state.invite(key.public(), &invitation)?;
    Ok(Code {
        key,
        gateway,
        details: Details {
            addresses: join.addresses.clone(),
            relay_url: config.relay.as_ref().map(|relay| relay.url.clone()),
            hostnames,
        },
    })
}

/// What became of a try to join that did not work.
enum Failed {
    /// The key has got no rights.
    Refused(anyhow::Error),
    /// The gateway may have given them. Its disk can be slow, or the answer was lost.
    NoAnswer(anyhow::Error),
}

/// Uses the code to give its host names to `key`.
async fn join(code: &Code, key: PeerKey, relay_ca_file: Option<&Path>) -> Result<(), Failed> {
    let mut has_asked = false;
    match ask(code, key, relay_ca_file, &mut has_asked).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(refused)) => Err(Failed::Refused(refused)),
        Err(error) if has_asked => Err(Failed::NoAnswer(error)),
        Err(error) => Err(Failed::Refused(error)),
    }
}

/// The inner error is what the gateway answered. `has_asked` is set as soon as it can have heard the question.
async fn ask(
    code: &Code,
    key: PeerKey,
    relay_ca_file: Option<&Path>,
    has_asked: &mut bool,
) -> anyhow::Result<anyhow::Result<()>> {
    let addresses = resolve(&code.details.addresses).await;
    let relay_url = code.details.relay_url.as_ref();
    let relay = relay_url.map(|url| Relay {
        url,
        ca_file: relay_ca_file,
    });
    let settings = TransportSettings::default();
    let endpoint = Endpoint::dialing(code.key.clone(), relay, &settings).await?;
    let asked = timeout(ANSWER, async {
        let connection = endpoint.connect(code.gateway, addresses, relay_url).await?;
        let answer = async {
            let (mut send, mut recv) = connection.open().await?;
            *has_asked = true;
            wire::write_message(&mut send, &Join { key }).await?;
            let Joined {} = wire::read_message(&mut recv).await?;
            anyhow::Ok(())
        };
        match (answer.await, connection.close_reason()) {
            (Ok(()), _) => Ok(Ok(())),
            // The reason for a refusal is on the connection, not on the stream.
            (Err(_), Some(Closed::ByPeer { code, .. }))
                if code == u64::from(close::UNKNOWN_KEY) =>
            {
                Ok(Err(anyhow::anyhow!(
                    "the gateway does not know this code; it works once, and for ten minutes"
                )))
            }
            (Err(_), Some(reason @ Closed::ByPeer { code, .. }))
                if code == u64::from(close::NOT_JOINED) =>
            {
                Ok(Err(reason.into()))
            }
            (Err(_), Some(reason)) => Err(reason.into()),
            (Err(error), None) => Err(error),
        }
    });
    let result = asked.await;
    endpoint.close().await;
    result.context("no answer from the gateway; the code may also be used or too old")?
}

/// Joins and writes everything `evapod run` needs into a new folder. `folder` must not exist.
/// Returns the host names.
pub async fn set_up(
    code: &str,
    origin: &str,
    folder: &Path,
    relay_ca_file: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    let code: Code = code.parse()?;
    ensure!(
        code.details
            .addresses
            .iter()
            .all(|address| has_port(address)),
        "the gateway's file has an address without a port under `join.addresses`. Its owner has to correct that and \
         make a new code"
    );
    // Everything that can be wrong here is found before the code is used up.
    Ingress::new(&[IngressConfig {
        path: "/".into(),
        origin: origin.into(),
    }])?;
    files::create_private_folder(folder)
        .with_context(|| format!("cannot create the folder {}", folder.display()))?;
    let result = async {
        let key_file = folder.join("agent.key");
        let key = keys::create(&key_file)?;
        let text = agent_file(&code, origin, relay_ca_file)?;
        files::create_private(&folder.join("agent.toml"), text.as_bytes())?;
        anyhow::Ok(join(&code, key, relay_ca_file).await)
    };
    let error = match result.await {
        Ok(Ok(())) => return Ok(code.details.hostnames),
        Ok(Err(Failed::NoAnswer(error))) => {
            return Err(error.context(format!(
                "the gateway has heard the code, but its answer did not come. It may have let this agent in all the \
                 same, so {} stays. Go on as if it had worked. If the gateway does not allow this agent then, remove \
                 that folder and ask for a new code",
                folder.display()
            )));
        }
        Ok(Err(Failed::Refused(error))) | Err(error) => error,
    };
    // Only what was made here a moment ago.
    for file in ["agent.key", "agent.toml"] {
        let _ = fs::remove_file(folder.join(file));
    }
    let _ = fs::remove_dir(folder);
    Err(error)
}

fn agent_file(code: &Code, origin: &str, relay_ca_file: Option<&Path>) -> anyhow::Result<String> {
    let text = |text: &str| toml::Value::String(text.into()).to_string();
    let addresses: Vec<_> = code.details.addresses.iter().map(|a| text(a)).collect();
    let mut file = format!(
        "[connector]\nkind = \"evapod\"\nsecret_key_file = \"agent.key\"\n\n[connector.gateway]\nid = \"{}\"\naddresses = [{}]\n",
        code.gateway,
        addresses.join(", "),
    );
    if let Some(url) = &code.details.relay_url {
        file += &format!("relay_url = {}\n", text(&url.to_string()));
    }
    if let Some(ca_file) = relay_ca_file {
        let ca_file = ca_file.canonicalize()?;
        let ca_file = ca_file
            .to_str()
            .context("the name of the file is not text")?;
        file += &format!("relay_ca_file = {}\n", text(ca_file));
    }
    file += "\n# So that visitors cannot fill your internet connection, in megabits per second:\n\
             # [connector.bandwidth]\n# to_visitors_mbit = 20\n# from_visitors_mbit = 50\n";
    file += &format!(
        "\n# The certificates come from Let's Encrypt. For trying things out without its limits, add this to\n\
         # `certificate`; browsers do not trust the certificates from there:\n\
         # directory_url = \"{LETS_ENCRYPT_STAGING}\"\n"
    );
    for hostname in &code.details.hostnames {
        file += &format!(
            "\n[[connector.site]]\nhostname = {}\ningress = [{{ origin = {} }}]\n\
             certificate = {{ from = \"acme\", cache_dir = \"acme\" }}\n",
            text(hostname),
            text(origin),
        );
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentConfig, CertificateConfig, ConnectorConfig, LETS_ENCRYPT};

    fn code() -> Code {
        Code {
            key: SecretKey::generate(),
            gateway: SecretKey::generate().public(),
            details: Details {
                addresses: vec!["gateway.example.com:443".into()],
                relay_url: Some("https://relay.example.com".parse().unwrap()),
                hostnames: vec!["app.example.com".into(), "b.example.com".into()],
            },
        }
    }

    #[test]
    fn a_code_survives_being_copied() {
        let code = code();
        let text = code.to_string();
        let copy: Code = format!(" {text}\n").parse().unwrap();
        assert_eq!(copy.to_string(), text);
        assert_eq!(copy.gateway, code.gateway);
        assert_eq!(copy.key.public(), code.key.public());
        assert_eq!(copy.details.hostnames, code.details.hostnames);
    }

    #[test]
    fn a_damaged_code_is_an_error_that_does_not_repeat_it() {
        let text = code().to_string();
        for damaged in [
            "",
            "evapod1-",
            &text[8..],
            &text[..100],
            &text[..text.len() - 3],
        ] {
            let Err(error) = damaged.parse::<Code>() else {
                panic!("{damaged:?} was read");
            };
            assert!(damaged.len() < 9 || !format!("{error:#}").contains(&damaged[8..]));
        }
    }

    #[test]
    fn a_code_cannot_write_on_the_screen() {
        let mut code = code();
        code.details.hostnames = vec!["a.example\u{1b}[2J".into()];
        assert!(code.to_string().parse::<Code>().is_err());
    }

    /// The agent could not read the file that it writes with this.
    #[tokio::test]
    async fn a_code_with_an_address_without_a_port_names_who_has_to_correct_it() {
        let mut code = code();
        code.details.addresses.push("gateway.example.com".into());
        let folder = tempfile::tempdir().unwrap();
        let new = folder.path().join("agent");
        let code = code.to_string();
        let result = set_up(&code, "http://127.0.0.1:1", &new, None).await;
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("join.addresses") && error.contains("new code"),
            "{error}"
        );
        assert!(!new.exists());
    }

    #[test]
    fn the_written_file_can_be_read() {
        let code = code();
        let text = agent_file(&code, "http://127.0.0.1:3000", None).unwrap();
        let config: AgentConfig = toml::from_str(&text).unwrap();
        let ConnectorConfig::Evapod(config) = config.connector else {
            panic!("the wrong connector");
        };
        assert_eq!(config.secret_key_file, Path::new("agent.key"));
        assert_eq!(config.gateway.id, code.gateway);
        assert_eq!(config.sites[1].hostname, "b.example.com");
        let CertificateConfig::Acme(acme) = &config.sites[0].certificate else {
            panic!("the wrong certificate");
        };
        assert_eq!(acme.directory_url, LETS_ENCRYPT);
        // And so can the part that is only proposed.
        let text = text
            .replace("# [", "[")
            .replace("# to", "to")
            .replace("# from", "from");
        let config: AgentConfig = toml::from_str(&text).unwrap();
        let ConnectorConfig::Evapod(config) = config.connector else {
            panic!("the wrong connector");
        };
        assert_eq!(config.bandwidth.to_visitors_mbit.unwrap().get(), 20);
    }
}
