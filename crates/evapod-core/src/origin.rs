//! A web server that visitors' requests go to, and whether it answers.

use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use http::{
    Uri,
    uri::{Authority, Scheme},
};
use hyper::service::Service;
use hyper_util::{client::legacy::connect::HttpConnector, service::TowerToHyperService};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
};
use tracing::{info, warn};

use crate::state::now;

const CONNECT: Duration = Duration::from_secs(5);
/// Between two looks whether it takes connections.
const LOOK_AGAIN: Duration = Duration::from_secs(10);
/// What stands in front of a web server, such as Docker, can take a connection and close it at once.
const STAYS_OPEN: Duration = Duration::from_secs(1);
/// Any visitor can cause this line, so it does not come more often.
const SAY_AGAIN: Duration = Duration::from_secs(60 * 60);

/// Visitors decide what is asked, and many web servers close the connection on a request that they do not
/// like. So a request without an answer is only a reason to look ourselves, and never proof that the
/// web server is down.
#[derive(Debug)]
pub struct Origin {
    authority: Authority,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    down: Option<OriginDown>,
    /// A task looks at it, one at a time.
    is_watched: bool,
    /// Another request had no answer since the last look.
    look_again: bool,
    said: Option<Instant>,
}

/// It takes no connection, so visitors get an error from evapod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginDown {
    pub origin: String,
    /// In seconds since 1970.
    pub since: u64,
    pub problem: String,
}

/// A request that waits for its answer. When it is dropped before, also because the visitor left, the
/// origin is looked at.
pub struct Asked<'a> {
    origin: &'a Arc<Origin>,
    site: &'a str,
    is_answered: bool,
}

impl Asked<'_> {
    pub fn answered(mut self) {
        self.is_answered = true;
    }
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        if !self.is_answered {
            self.origin.look(self.site);
        }
    }
}

/// For all requests, so that a look finds what they find. When a name has several addresses, it does not wait
/// long for the first before it tries the next.
pub fn connector() -> HttpConnector {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(CONNECT));
    connector
}

impl Origin {
    pub fn parse(origin: &str) -> anyhow::Result<Self> {
        // The messages go into the log and the status, so they repeat neither these nor a path with a token in it.
        ensure!(
            !origin.contains('@'),
            "the origin must not carry credentials"
        );
        let host = origin.find("://").map_or(0, |scheme| scheme + 3);
        let end = origin[host..].find(['/', '?', '#']);
        let shown = &origin[..end.map_or(origin.len(), |end| host + end)];
        let uri: Uri = origin
            .parse()
            .with_context(|| format!("the origin {shown:?} is not a URL"))?;
        if uri.scheme_str() != Some("http") {
            bail!("the origin {shown:?} must start with http://");
        }
        ensure!(
            uri.path() == "/" && uri.query().is_none(),
            "the origin {shown:?} must not have a path"
        );
        let authority = uri
            .into_parts()
            .authority
            .context("the origin has no host")?;
        Ok(Self {
            authority,
            seen: Mutex::default(),
        })
    }

    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    pub async fn connect(&self) -> anyhow::Result<TcpStream> {
        let address = Uri::builder()
            .scheme(Scheme::HTTP)
            .authority(self.authority.clone())
            .path_and_query("/")
            .build()?;
        let stream = timeout(CONNECT, TowerToHyperService::new(connector()).call(address))
            .await
            .context("it did not accept a connection in time")?
            .context("cannot connect")?;
        Ok(stream.into_inner())
    }

    fn seen<T>(&self, change: impl FnOnce(&mut Seen) -> T) -> T {
        change(&mut self.seen.lock().expect("no panic while held"))
    }

    pub fn down(&self) -> Option<OriginDown> {
        self.seen(|seen| seen.down.clone())
    }

    pub fn asked<'a>(self: &'a Arc<Self>, site: &'a str) -> Asked<'a> {
        Asked {
            origin: self,
            site,
            is_answered: false,
        }
    }

    /// A visitor got an error instead of an answer. The status shows only whether it is down, so this is
    /// how the owner of a web server that takes connections and then fails hears of it.
    pub fn failed(&self, site: &str, problem: &anyhow::Error) {
        let is_new = self.seen(|seen| {
            let is_new = seen.said.is_none_or(|said| said.elapsed() >= SAY_AGAIN);
            if is_new {
                seen.said = Some(Instant::now());
            }
            is_new
        });
        if is_new {
            warn!(
                site, origin = %self.authority, problem = format!("{problem:#}"),
                "a visitor got an error, because the web server gave no answer; this is said once an hour"
            );
        }
    }

    fn look(self: &Arc<Self>, site: &str) {
        let is_first = self.seen(|seen| {
            seen.look_again = true;
            !std::mem::replace(&mut seen.is_watched, true)
        });
        if is_first {
            tokio::spawn(watch(Arc::downgrade(self), site.to_owned()));
        }
    }

    /// An error if visitors cannot get anywhere. Sends nothing, because its owner does not expect requests
    /// of ours.
    async fn takes_connections(&self) -> anyhow::Result<()> {
        let stream = self.connect().await?;
        match timeout(STAYS_OPEN, stream.peek(&mut [0])).await {
            Err(_) | Ok(Ok(1..)) => Ok(()),
            Ok(Ok(0) | Err(_)) => bail!("it closes each connection at once"),
        }
    }
}

/// Looks as long as the origin is down or requests have no answer. Ends also when nobody uses it any more.
async fn watch(known: Weak<Origin>, site: String) {
    loop {
        let Some(origin) = known.upgrade() else {
            return;
        };
        origin.seen(|seen| seen.look_again = false);
        let found = origin.takes_connections().await;
        let was_down = origin.seen(|seen| match &found {
            Ok(()) => seen.down.take().is_some(),
            Err(problem) => {
                let was_down = seen.down.is_some();
                seen.down.get_or_insert_with(|| OriginDown {
                    origin: origin.authority.to_string(),
                    since: now(),
                    problem: format!("{problem:#}"),
                });
                was_down
            }
        });
        match (was_down, found) {
            (false, Err(problem)) => warn!(
                site, origin = %origin.authority, problem = format!("{problem:#}"),
                "the web server is down, so visitors get an error"
            ),
            (true, Ok(())) => info!(site, origin = %origin.authority, "the web server is back"),
            _ => {}
        }
        drop(origin);
        tokio::time::sleep(LOOK_AGAIN).await;
        let Some(origin) = known.upgrade() else {
            return;
        };
        let is_done = origin.seen(|seen| {
            let is_done = seen.down.is_none() && !seen.look_again;
            seen.is_watched = !is_done;
            is_done
        });
        if is_done {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::{TcpListener, TcpSocket};

    use super::*;

    async fn listening() -> (TcpListener, Arc<Origin>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = Origin::parse(&format!("http://{address}")).unwrap();
        (listener, origin.into())
    }

    /// A clock that is stopped for a whole test jumps while the system is still busy with a connection, and the
    /// connection is given up. This one goes on, and only jumps here.
    async fn jump(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }

    /// Ten times as fast as the clock, which leaves half a second for a connection.
    async fn wait_for<T>(what: impl Future<Output = T>) -> T {
        let start = std::time::Instant::now();
        let mut what = std::pin::pin!(what);
        loop {
            match timeout(Duration::from_millis(100), &mut what).await {
                Ok(done) => return done,
                Err(_) => jump(Duration::from_millis(900)).await,
            }
            assert!(start.elapsed() < Duration::from_secs(60), "it never comes");
        }
    }

    async fn until(what: impl Fn() -> bool) {
        wait_for(async {
            while !what() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn one_that_closes_at_once_takes_no_connections() {
        let (listener, origin) = listening().await;
        origin.takes_connections().await.unwrap();
        tokio::spawn(async move {
            loop {
                drop(listener.accept().await);
            }
        });
        let error = origin.takes_connections().await.unwrap_err();
        assert!(error.to_string().contains("at once"), "{error:#}");
        let origin = Origin::parse("http://127.0.0.1:1").unwrap();
        let error = origin.takes_connections().await.unwrap_err();
        assert!(format!("{error:#}").contains("cannot connect"), "{error:#}");
    }

    #[tokio::test]
    async fn it_is_down_until_it_takes_connections_again() {
        // Nobody else gets this port, and it takes no connections yet.
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let origin = Arc::new(Origin::parse(&format!("http://{address}")).unwrap());
        drop(origin.asked("app.example.com"));
        until(|| origin.down().is_some()).await;
        assert_eq!(origin.down().unwrap().origin, address.to_string());

        let _ = timeout(3 * LOOK_AGAIN, wait_for(std::future::pending::<()>())).await;
        assert!(origin.down().is_some());
        let _listener = socket.listen(16).unwrap();
        until(|| origin.down().is_none()).await;
        until(|| !origin.seen(|seen| seen.is_watched)).await;
    }

    #[tokio::test]
    async fn a_failure_after_a_look_is_not_forgotten() {
        let (listener, origin) = listening().await;
        drop(origin.asked("app.example.com"));
        let _first = listener.accept().await.unwrap();
        drop(origin.asked("app.example.com"));
        let _second = wait_for(listener.accept()).await.unwrap();
        until(|| !origin.seen(|seen| seen.is_watched)).await;
    }

    #[tokio::test]
    async fn an_answer_is_no_reason_to_look() {
        let (_listener, origin) = listening().await;
        origin.asked("app.example.com").answered();
        assert!(!origin.seen(|seen| seen.is_watched));
        drop(origin.asked("app.example.com"));
        assert!(origin.seen(|seen| seen.is_watched));
    }

    /// Otherwise somebody who sends a hundred requests a second makes a hundred connections more.
    #[tokio::test]
    async fn many_requests_without_an_answer_are_one_look_every_ten_seconds() {
        let (listener, origin) = listening().await;
        let looks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = looks.clone();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                open.push(listener.accept().await.unwrap());
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        for _ in 0..600 {
            drop(origin.asked("app.example.com"));
            jump(Duration::from_millis(98)).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let looks = looks.load(std::sync::atomic::Ordering::Relaxed);
        assert!((3..=7).contains(&looks), "{looks} looks in a minute");
        assert_eq!(origin.down(), None);
    }

    #[tokio::test]
    async fn an_address_without_a_port_means_port_80() {
        for (origin, address) in [
            ("http://127.0.0.1", "127.0.0.1:80"),
            ("http://[::1]", "[::1]:80"),
        ] {
            // Nobody listens there on most machines, but the error names the address.
            match Origin::parse(origin).unwrap().connect().await {
                Ok(stream) => assert_eq!(stream.peer_addr().unwrap().to_string(), address),
                Err(error) => {
                    let mut causes = error.chain().map(|cause| format!("{cause:?}"));
                    assert!(causes.any(|cause| cause.contains(address)), "{error:?}");
                }
            }
        }
    }
}
