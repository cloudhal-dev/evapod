//! What the gateway and the agent say to each other inside their QUIC connection.
//!
//! The agent opens one stream and sends [`Register`]; the gateway answers with [`Registered`]. Both keep
//! their halves of it open. When the agent ends its half, it is leaving, and the gateway ends its own to
//! confirm that. A half that is reset says nothing.
//!
//! After the registration the gateway opens one stream per visitor connection. It starts with a
//! [`VisitorHeader`] and then carries the visitor's bytes unchanged, still encrypted by TLS.

use std::net::{IpAddr, SocketAddr};

use crate::{status::plain, transport::PeerKey};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The application protocol. A change to anything in this file needs a new one.
pub const ALPN: &[u8] = b"evapod/4";
/// The one before, which both sides still speak. In it, each side ends its half of the stream right after the
/// registration, and an agent does not say that it leaves.
pub const ALPN_BEFORE: &[u8] = b"evapod/3";

/// The most connections one agent keeps, and the most the gateway accepts from one key.
pub const MAX_CONNECTIONS: u8 = 16;

/// Codes sent when a connection is closed.
pub mod close {
    pub const SHUTDOWN: u32 = 0;
    pub const UNKNOWN_KEY: u32 = 1;
    /// The key has [`super::MAX_CONNECTIONS`] already, and none can make room.
    pub const TOO_MANY: u32 = 2;
    /// Another run of the same key needed the place: a newer one, or this one was leaving.
    pub const PUSHED_ASIDE: u32 = 3;
    /// The key may now serve other host names than before. The agent should register again.
    pub const NAMES_CHANGED: u32 = 4;
    /// An invitation could not be used.
    pub const NOT_JOINED: u32 = 5;
    /// The agent sent something that has no place in the protocol.
    pub const UNEXPECTED: u32 = 6;
}

/// Codes sent when a visitor stream is reset.
pub mod reset {
    pub const VISITOR_GONE: u32 = 1;
    pub const AGENT_GONE: u32 = 2;
    /// The gateway has found a better agent for this visitor.
    pub const NOT_NEEDED: u32 = 3;
    /// An agent gives a connection up and does not leave.
    pub const NOT_LEAVING: u32 = 4;
}

const MAX_MESSAGE: usize = 64 * 1024;
const MAX_NAME: usize = 253;

/// The agent's request to serve host names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub hostnames: Vec<String>,
    /// Differs for every start of an agent. The gateway shares visitors between the connections of
    /// one run, and prefers the newest run to one that may already be dead.
    pub run: u64,
}

/// The gateway's answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registered {
    pub accepted: Vec<String>,
    pub refused: Vec<String>,
}

/// What is sent in place of [`Register`] by somebody who dials with the key of an invitation: the
/// public key that shall get the rights.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    pub key: PeerKey,
}

/// The gateway's answer to [`Join`]. The key has its rights now.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Joined {}

pub async fn write_message<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &T,
) -> anyhow::Result<()> {
    let body = serde_json::to_vec(message)?;
    anyhow::ensure!(body.len() <= MAX_MESSAGE, "the message is too large");
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(&body).await?;
    Ok(())
}

pub async fn read_message<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> anyhow::Result<T> {
    let len = stream.read_u32().await? as usize;
    anyhow::ensure!(len <= MAX_MESSAGE, "the message is too large");
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    // The error repeats words of the other side, and people see it in a terminal.
    serde_json::from_slice(&body)
        .map_err(|error| anyhow::anyhow!("not a message: {}", plain(&error.to_string())))
}

/// Who a visitor is, as the gateway saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisitorHeader {
    pub address: SocketAddr,
    pub server_name: String,
}

impl VisitorHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.server_name.len());
        // An IPv4 visitor on a dual-stack socket is still an IPv4 visitor.
        match self.address.ip().to_canonical() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend(ip.octets());
            }
        }
        out.extend(self.address.port().to_be_bytes());
        out.push(self.server_name.len() as u8);
        out.extend(self.server_name.as_bytes());
        out
    }

    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<Self> {
        let ip = match stream.read_u8().await? {
            4 => {
                let mut octets = [0; 4];
                stream.read_exact(&mut octets).await?;
                IpAddr::from(octets)
            }
            6 => {
                let mut octets = [0; 16];
                stream.read_exact(&mut octets).await?;
                IpAddr::from(octets)
            }
            other => anyhow::bail!("unknown address family {other}"),
        };
        let port = stream.read_u16().await?;
        let len = stream.read_u8().await? as usize;
        anyhow::ensure!(len <= MAX_NAME, "the server name is too long");
        let mut name = vec![0; len];
        stream.read_exact(&mut name).await?;
        Ok(Self {
            address: SocketAddr::new(ip, port),
            server_name: String::from_utf8(name)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn round_trip(address: &str) -> VisitorHeader {
        let header = VisitorHeader {
            address: address.parse().unwrap(),
            server_name: "app.example.com".into(),
        };
        VisitorHeader::read(&mut header.encode().as_slice())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_error_repeats_nothing_that_a_terminal_obeys() {
        let body = b"{\"\\u001b[2Jgone\":1}";
        let mut message = (body.len() as u32).to_be_bytes().to_vec();
        message.extend(body);
        let error = read_message::<Joined>(&mut message.as_slice()).await;
        let error = format!("{:#}", error.unwrap_err());
        assert!(
            error.contains("[2Jgone") && !error.contains('\u{1b}'),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn the_visitor_header_survives_the_wire() {
        for address in ["192.0.2.7:50000", "[2001:db8::7]:443"] {
            let header = round_trip(address).await;
            assert_eq!(header.address.to_string(), address);
            assert_eq!(header.server_name, "app.example.com");
        }
    }

    #[tokio::test]
    async fn a_mapped_address_becomes_ipv4() {
        let header = round_trip("[::ffff:192.0.2.7]:50000").await;
        assert_eq!(header.address.to_string(), "192.0.2.7:50000");
    }

    #[tokio::test]
    async fn bad_headers_are_errors() {
        for bytes in [
            [].as_slice(),
            &[5, 1, 2, 3, 4, 0, 80, 0],
            &[4, 1, 2, 3],
            &[4, 1, 2, 3, 4, 0, 80, 9, b'a'],
            &[4, 1, 2, 3, 4, 0, 80, 1, 0xff],
            &[4, 1, 2, 3, 4, 0, 80, 255],
        ] {
            assert!(
                VisitorHeader::read(&mut &*bytes).await.is_err(),
                "{bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_message_that_claims_to_be_huge_is_refused() {
        let mut bytes = &[0xff, 0xff, 0xff, 0xff, b'{'][..];
        assert!(read_message::<Register>(&mut bytes).await.is_err());
    }
}
