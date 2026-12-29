//! A web server that visitors' requests go to, and whether it answers.

use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use http::{Uri, uri::Authority};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, time::timeout};
use tracing::{info, warn};

use crate::state::now;

pub const CONNECT: Duration = Duration::from_secs(5);
/// Between two looks whether it is back. Only this look says so and no visitor does. Otherwise somebody
/// who can make a single request fail could fill the log.
const LOOK_AGAIN: Duration = Duration::from_secs(10);
/// What stands in front of a web server, such as Docker, can take a connection and close it at once.
const STAYS_OPEN: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub struct Origin {
    authority: Authority,
    down: Mutex<Option<OriginDown>>,
}

/// Visitors get a 502 from evapod instead of an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginDown {
    pub origin: String,
    /// In seconds since 1970.
    pub since: u64,
    pub problem: String,
}

impl Origin {
    pub fn parse(origin: &str) -> anyhow::Result<Self> {
        let uri: Uri = origin
            .parse()
            .with_context(|| format!("the origin {origin:?} is not a URL"))?;
        if uri.scheme_str() != Some("http") {
            bail!("the origin {origin:?} must start with http://");
        }
        ensure!(
            uri.path() == "/" && uri.query().is_none(),
            "the origin {origin:?} must not have a path"
        );
        let authority = uri
            .into_parts()
            .authority
            .context("the origin has no host")?;
        ensure!(
            !authority.as_str().contains('@'),
            "the origin must not carry credentials"
        );
        Ok(Self {
            authority,
            down: Mutex::default(),
        })
    }

    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    pub async fn connect(&self) -> anyhow::Result<TcpStream> {
        let port = self.authority.port_u16().unwrap_or(80);
        // An IPv6 address is in brackets, and only this form of the call takes them off.
        let address = format!("{}:{port}", self.authority.host());
        timeout(CONNECT, TcpStream::connect(address))
            .await
            .context("it did not accept a connection in time")?
            .context("cannot connect")
    }

    /// `None` as long as it answers, as far as anybody has asked.
    pub fn down(&self) -> Option<OriginDown> {
        self.down.lock().expect("no panic while held").clone()
    }

    /// A visitor of `site` had no answer, and that was not up to the visitor. Says it once, and then looks
    /// from time to time whether it is back.
    pub fn failed(self: &Arc<Self>, site: &str, problem: &anyhow::Error) {
        let mut down = self.down.lock().expect("no panic while held");
        if down.is_some() {
            return;
        }
        let problem = format!("{problem:#}");
        warn!(
            site, origin = %self.authority, problem,
            "the web server does not answer, so visitors get an error"
        );
        *down = Some(OriginDown {
            origin: self.authority.to_string(),
            since: now(),
            problem,
        });
        tokio::spawn(until_it_is_back(Arc::downgrade(self), site.to_owned()));
    }

    /// Sends nothing, because a request of ours would be one that its owner does not expect.
    async fn stands(&self) -> bool {
        let Ok(stream) = self.connect().await else {
            return false;
        };
        match timeout(STAYS_OPEN, stream.peek(&mut [0])).await {
            Ok(Ok(read)) => read > 0,
            Ok(Err(_)) => false,
            Err(_) => true,
        }
    }
}

/// Ends also when nobody uses the origin any more.
async fn until_it_is_back(origin: Weak<Origin>, site: String) {
    loop {
        tokio::time::sleep(LOOK_AGAIN).await;
        let Some(origin) = origin.upgrade() else {
            return;
        };
        if origin.stands().await {
            *origin.down.lock().expect("no panic while held") = None;
            info!(site, origin = %origin.authority, "the web server is back");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn listening() -> (TcpListener, Arc<Origin>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = Origin::parse(&format!("http://{address}")).unwrap();
        (listener, origin.into())
    }

    #[tokio::test]
    async fn one_that_closes_at_once_does_not_count_as_back() {
        let (listener, origin) = listening().await;
        assert!(origin.stands().await, "it takes connections");
        tokio::spawn(async move {
            loop {
                drop(listener.accept().await);
            }
        });
        // The first one was still waiting to be accepted.
        assert!(!origin.stands().await, "it closes them");
        let (listener, origin) = listening().await;
        drop(listener);
        assert!(!origin.stands().await, "nobody is there");
    }

    #[tokio::test]
    async fn it_is_down_once_and_until_it_is_back() {
        let (listener, origin) = listening().await;
        let address = listener.local_addr().unwrap();
        drop(listener);
        origin.failed("app.example.com", &anyhow::anyhow!("first"));
        origin.failed("app.example.com", &anyhow::anyhow!("second"));
        assert_eq!(origin.down().unwrap().problem, "first");
        assert_eq!(origin.down().unwrap().origin, address.to_string());

        // From here on the clock jumps whenever nothing else is left to do.
        tokio::time::pause();
        tokio::time::sleep(3 * LOOK_AGAIN).await;
        assert!(origin.down().is_some());
        let _listener = TcpListener::bind(address).await.unwrap();
        timeout(10 * LOOK_AGAIN, async {
            while origin.down().is_some() {
                tokio::time::sleep(STAYS_OPEN).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_address_without_a_port_means_port_80() {
        for (origin, address) in [
            ("http://127.0.0.1", "127.0.0.1:80"),
            ("http://[::1]", "[::1]:80"),
        ] {
            // Nobody listens there on most machines. What counts is that the address was understood.
            match Origin::parse(origin).unwrap().connect().await {
                Ok(stream) => assert_eq!(stream.peer_addr().unwrap().to_string(), address),
                Err(error) => assert!(!format!("{error:#}").contains("invalid"), "{error:#}"),
            }
        }
    }
}
