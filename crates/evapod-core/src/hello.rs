//! Reads the server name from a visitor's TLS ClientHello without consuming it.
//!
//! The bytes come from anyone on the internet, so the parsing is left to rustls. This module only
//! bounds how much and how long it reads.

use std::{io::Cursor, time::Duration};

use rustls::server::Acceptor;
use tokio::net::TcpStream;

use crate::acme;

/// The most a ClientHello may take. Post-quantum key shares bring a normal one to about 1.8 KB.
pub const MAX_HELLO: usize = 16 * 1024;

const FIRST_PAUSE: Duration = Duration::from_millis(1);
const LONGEST_PAUSE: Duration = Duration::from_millis(50);

/// What the gateway needs from a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// The requested host name, in lower case.
    pub server_name: String,
    /// It comes from a certificate authority that checks who answers for this name.
    pub is_check: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    #[error("the ClientHello is not valid TLS: {0}")]
    Malformed(rustls::Error),
    #[error("the ClientHello names no server")]
    NoServerName,
    #[error("the ClientHello is larger than {MAX_HELLO} bytes")]
    TooLarge,
    #[error("the visitor closed the connection before sending a ClientHello")]
    Closed,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Parses the start of a TLS connection. `None` means more bytes are needed.
pub fn parse_hello(bytes: &[u8]) -> Result<Option<Hello>, HelloError> {
    let mut acceptor = Acceptor::default();
    let mut input = Cursor::new(bytes);
    while (input.position() as usize) < bytes.len() {
        acceptor.read_tls(&mut input)?;
        match acceptor.accept() {
            Ok(None) => {}
            Ok(Some(accepted)) => {
                let hello = accepted.client_hello();
                let name = hello.server_name().ok_or(HelloError::NoServerName)?;
                return Ok(Some(Hello {
                    server_name: name.to_ascii_lowercase(),
                    is_check: acme::is_check(&hello),
                }));
            }
            Err((error, _alert)) => return Err(HelloError::Malformed(error)),
        }
    }
    Ok(None)
}

/// Peeks at the socket until a whole ClientHello is there. The bytes stay in the socket, so the
/// connection can be handed on untouched. The caller sets the deadline.
pub async fn peek_hello(stream: &TcpStream) -> Result<Hello, HelloError> {
    let mut buffer = vec![0; MAX_HELLO];
    let mut seen = 0;
    let mut pause = FIRST_PAUSE;
    loop {
        let len = stream.peek(&mut buffer).await?;
        if len == 0 {
            return Err(HelloError::Closed);
        }
        if len > seen {
            seen = len;
            if let Some(hello) = parse_hello(&buffer[..len])? {
                return Ok(hello);
            }
        }
        if len == buffer.len() {
            return Err(HelloError::TooLarge);
        }
        // A peeked socket stays readable, so waiting for readiness would spin.
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// A fatal TLS alert record, for a visitor the gateway cannot serve. The gateway holds no
/// certificate, so an alert before the handshake is the only answer it can give.
pub fn fatal_alert(description: u8) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, description]
}

/// RFC 6066: no server is known by this name.
pub const ALERT_UNRECOGNIZED_NAME: u8 = 112;
/// RFC 8446: something failed on our side.
pub const ALERT_INTERNAL_ERROR: u8 = 80;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};

    use super::*;

    fn client_hello(name: &'static str) -> Vec<u8> {
        client_hello_for(name, &[])
    }

    fn client_hello_for(name: &'static str, protocols: &[&[u8]]) -> Vec<u8> {
        let provider = crate::transport::crypto_provider();
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        let name = ServerName::try_from(name).unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn reads_the_name_in_lower_case() {
        let hello = parse_hello(&client_hello("App.Example.COM")).unwrap();
        assert_eq!(hello.unwrap().server_name, "app.example.com");
    }

    #[test]
    fn an_authority_that_checks_is_recognised() {
        let is_check = |protocols: &[&[u8]]| {
            let hello = parse_hello(&client_hello_for("app.example.com", protocols));
            hello.unwrap().unwrap().is_check
        };
        assert!(is_check(&[acme::CHECK_ALPN]));
        assert!(!is_check(&[]));
        assert!(!is_check(crate::certs::HTTP_ALPN));
        // RFC 8737, section 4: the check offers this protocol and no other.
        assert!(!is_check(&[acme::CHECK_ALPN, b"h2"]));
    }

    #[test]
    fn every_prefix_asks_for_more() {
        let bytes = client_hello("app.example.com");
        for len in 0..bytes.len() {
            assert!(matches!(parse_hello(&bytes[..len]), Ok(None)), "{len}");
        }
    }

    #[test]
    fn reads_a_hello_split_over_two_records() {
        let bytes = client_hello("app.example.com");
        let body = &bytes[5..];
        let (first, second) = body.split_at(40);
        let mut split = Vec::new();
        for part in [first, second] {
            split.extend([22, 3, 1]);
            split.extend((part.len() as u16).to_be_bytes());
            split.extend(part);
        }
        let hello = parse_hello(&split).unwrap();
        assert_eq!(hello.unwrap().server_name, "app.example.com");
    }

    #[test]
    fn ignores_what_follows_the_hello() {
        let mut bytes = client_hello("app.example.com");
        bytes.extend([0xff; 64]);
        assert!(parse_hello(&bytes).unwrap().is_some());
    }

    #[test]
    fn refuses_a_hello_without_a_name() {
        // An IP address is never sent as a server name.
        assert!(matches!(
            parse_hello(&client_hello("192.0.2.1")),
            Err(HelloError::NoServerName)
        ));
    }

    #[test]
    fn refuses_other_protocols() {
        for bytes in [
            b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n".as_slice(),
            b"SSH-2.0-OpenSSH_9.9\r\n",
            &[0; 64],
            &[0xff; 64],
        ] {
            assert!(matches!(parse_hello(bytes), Err(HelloError::Malformed(_))));
        }
    }

    #[test]
    fn no_corrupted_byte_panics_or_yields_a_bad_name() {
        let good = client_hello("app.example.com");
        for at in 0..good.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut bytes = good.clone();
                bytes[at] ^= flip;
                if let Ok(Some(hello)) = parse_hello(&bytes) {
                    let valid = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
                    assert!(hello.server_name.chars().all(valid), "{hello:?}");
                }
            }
        }
    }

    #[test]
    fn a_length_that_lies_does_not_pass() {
        let mut bytes = client_hello("app.example.com");
        // The handshake length claims 16 MB.
        bytes[6..9].copy_from_slice(&[0xff; 3]);
        assert!(!matches!(parse_hello(&bytes), Ok(Some(_))));
    }
}
