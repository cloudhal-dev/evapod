//! Terminates a visitor's TLS and proxies its HTTP requests to the origin.

use std::{
    convert::Infallible,
    pin::{Pin, pin},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, bail};
use bytes::Bytes;
use http::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    header::{ACCEPT, CONTENT_TYPE},
    uri::Scheme,
};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::{
    body::{Body as _, Incoming},
    client::conn::http1,
    server,
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{Instant, timeout},
};
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tracing::{debug, warn};

use crate::{
    certs::{HTTP_ALPN, HostCertificate},
    config::{IngressConfig, RequestLimit, SiteConfig},
    headers,
    inflow::{H2_WINDOW, ORIGIN_BUFFER, ORIGIN_CHUNK, Passing, Visitor},
    ingress::{Ingress, request_host},
    leaving::{self, Answer, Stay, Watched},
    limits::{ConnectionCap, Place, WaitingRoom},
    link::{Shared, Visit, tell_nobody},
    origin,
    splice::CHUNK,
    status::VisitorCounts,
    transport::POST_QUANTUM,
};

type Body = BoxBody<Bytes, hyper::Error>;

const TLS_HANDSHAKE: Duration = Duration::from_secs(10);
/// Shorter than the 5 seconds after which a common origin (Node.js) closes an idle connection, so
/// a request does not race with that close.
const ORIGIN_IDLE: Duration = Duration::from_secs(4);
const MAX_H2_STREAMS: u32 = 256;
/// What waits in one HTTP/2 answer when its visitor stops reading. All streams of a visitor can do
/// that at once, and the default of 400 KB would make it 100 MB.
const H2_ANSWER_BUFFER: usize = 32 * 1024;
/// The first line and all headers of an HTTP/1.1 request, and what is read at once. The default would let
/// each connection hold 400 KB that nobody counts. The library stops reading at this size, but the last read
/// can bring as much again.
const LONGEST_HEAD: usize = CHUNK;
/// Requests of all visitors under way at once. Each has a connection to its origin.
pub const MAX_REQUESTS: usize = 4_096;

/// One host name with its rules.
#[derive(Debug)]
pub struct Site {
    pub hostname: String,
    ingress: RwLock<Arc<Ingress>>,
    /// Set when it is shown for a while only.
    pub shared: Option<Shared>,
}

impl Site {
    pub fn new(hostname: &str, rules: &[IngressConfig]) -> anyhow::Result<Self> {
        let hostname = hostname.to_ascii_lowercase();
        let ingress = Ingress::new(rules).with_context(|| format!("the site {hostname}"))?;
        Ok(Self {
            hostname,
            ingress: RwLock::new(ingress.into()),
            shared: None,
        })
    }

    /// The rules now. A request keeps the ones it came with.
    pub fn ingress(&self) -> Arc<Ingress> {
        self.ingress.read().expect("no panic while held").clone()
    }

    /// Puts other rules in force for the next request.
    pub fn change(&self, rules: Ingress) {
        *self.ingress.write().expect("no panic while held") = rules.into();
    }
}

/// A site whose visitors' TLS ends here.
#[derive(Debug)]
pub struct TlsSite {
    pub site: Arc<Site>,
    pub certificate: Arc<HostCertificate>,
}

impl TlsSite {
    pub fn new(config: &SiteConfig) -> anyhow::Result<Self> {
        let mut site = Site::new(&config.hostname, &config.rules)?;
        site.shared.clone_from(&config.shared);
        let certificate = HostCertificate::new(&site.hostname, &config.certificate, HTTP_ALPN)
            .with_context(|| format!("the site {}", site.hostname))?;
        Ok(Self {
            site: Arc::new(site),
            certificate: certificate.into(),
        })
    }
}

/// Keeps connections to the origins.
#[derive(Debug, Clone)]
pub struct Proxy {
    origins: Client<HttpConnector, Body>,
    counts: Arc<Counts>,
    underway: Arc<ConnectionCap>,
}

/// Serves a connection until it ends, or says goodbye when nobody uses it or the agent leaves. `since` is when
/// its TLS handshake was over.
async fn serve_until_goodbye<C>(
    connection: C,
    stay: &Stay,
    since: Instant,
    say_goodbye: impl FnOnce(Pin<&mut C>),
) -> anyhow::Result<()>
where
    C: Future<Output = hyper::Result<()>>,
{
    let mut connection = pin!(connection);
    tokio::select! {
        // Its own turn first, because a request may have arrived already.
        biased;
        served = connection.as_mut() => return served.map_err(Into::into),
        () = stay.idle() => {}
        () = stay.sent_away(since) => {}
    }
    say_goodbye(connection.as_mut());
    tokio::select! {
        served = connection.as_mut() => return served.map_err(Into::into),
        // A visitor who answers nothing any more would otherwise stay.
        () = stay.said_goodbye() => {}
    }
    if stay.is_let_go() {
        return connection.await.map_err(Into::into);
    }
    Ok(())
}

/// Whether a browser's `EventSource` asks for a stream of events. It has no end, and the browser asks again when
/// it is cut. Others may ask with the same header for something that has an end, so the answer has to say it too.
fn is_for_events<B>(request: &Request<B>) -> bool {
    let accepts = request.headers().get(ACCEPT);
    let accepts = accepts.and_then(|accepts| accepts.to_str().ok());
    request.method() == Method::GET
        && accepts.is_some_and(|accepts| accepts.trim().eq_ignore_ascii_case("text/event-stream"))
}

fn is_of_events(headers: &HeaderMap) -> bool {
    let kind = headers.get(CONTENT_TYPE).map(|kind| kind.as_bytes());
    let kind = kind.and_then(|kind| kind.split(|byte| *byte == b';').next());
    kind.is_some_and(|kind| kind.trim_ascii().eq_ignore_ascii_case(b"text/event-stream"))
}

#[derive(Debug, Default)]
struct Counts {
    now: AtomicU64,
    since_start: AtomicU64,
    post_quantum: AtomicU64,
}

/// Counts a visitor as long as it is there.
struct Counted<'a>(&'a Counts);

impl<'a> Counted<'a> {
    fn new(counts: &'a Counts) -> Self {
        counts.now.fetch_add(1, Ordering::Relaxed);
        Self(counts)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Proxy {
    pub fn new(limit: RequestLimit) -> Self {
        let mut connector = origin::connector();
        connector.set_recv_buffer_size(Some(ORIGIN_BUFFER as usize));
        connector.set_send_buffer_size(Some(ORIGIN_BUFFER as usize));
        Self {
            origins: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(ORIGIN_IDLE)
                .http1_max_buf_size(ORIGIN_CHUNK)
                .build(connector),
            counts: Arc::default(),
            underway: ConnectionCap::new(MAX_REQUESTS, limit.0.get()),
        }
    }

    pub fn visitors(&self) -> VisitorCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        VisitorCounts {
            now: read(&self.counts.now),
            since_start: read(&self.counts.since_start),
            post_quantum: read(&self.counts.post_quantum),
        }
    }

    /// Serves one visitor connection until it ends or is cut. The address of `visitor` must come
    /// from the gateway or, in a direct setup, from the socket. `stay` comes from [`leaving::Leaving::arrives`].
    pub async fn serve<IO>(
        &self,
        io: IO,
        visitor: Arc<Visitor>,
        site: Arc<TlsSite>,
        stay: &Arc<Stay>,
    ) -> anyhow::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _counted = Counted::new(&self.counts);
        tokio::select! {
            served = self.serve_until_the_end(io, visitor.clone(), site, stay) => served,
            reason = visitor.cut() => bail!(reason),
        }
    }

    async fn serve_until_the_end<IO>(
        &self,
        io: IO,
        visitor: Arc<Visitor>,
        site: Arc<TlsSite>,
        stay: &Arc<Stay>,
    ) -> anyhow::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handshake = async {
            let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await?;
            let (config, is_check) = site.certificate.choose(&start.accepted);
            anyhow::Ok((start.into_stream(config).await?, is_check))
        };
        let (tls, is_check) = timeout(TLS_HANDSHAKE, handshake)
            .await
            .context("the TLS handshake took too long")??;
        if is_check {
            return Ok(());
        }
        self.counts.since_start.fetch_add(1, Ordering::Relaxed);
        let key_exchange = tls.get_ref().1.negotiated_key_exchange_group();
        if key_exchange.is_some_and(|group| group.name() == POST_QUANTUM) {
            self.counts.post_quantum.fetch_add(1, Ordering::Relaxed);
        }

        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        let since = Instant::now();
        let service = service_fn(|request| {
            let (proxy, visitor, site) = (self.clone(), visitor.clone(), site.site.clone());
            let (asked, mut unwritten) = stay.asks();
            async move {
                let mut response = proxy.answer(request, &visitor, &site, Some(asked)).await;
                if response.extensions_mut().remove::<Events>().is_some() {
                    unwritten.becomes_stream();
                }
                if response.extensions_mut().remove::<Own>().is_some() {
                    let refusal = visitor.refused();
                    response = response.map(|body| {
                        let body = body.map_frame(move |frame| {
                            let _until_it_is_sent = &refusal;
                            frame
                        });
                        body.boxed()
                    });
                }
                Ok::<_, Infallible>(response.map(|body| Answer::new(body, unwritten)))
            }
        });
        let io = TokioIo::new(Watched::new(tls, stay.clone()));
        // What TLS has agreed on, and not what the first bytes look like.
        if is_h2 {
            let mut server = server::conn::http2::Builder::new(TokioExecutor::new());
            server
                .timer(TokioTimer::new())
                .max_concurrent_streams(MAX_H2_STREAMS)
                .initial_connection_window_size(H2_WINDOW)
                .initial_stream_window_size(H2_WINDOW)
                .max_send_buf_size(H2_ANSWER_BUFFER)
                .keep_alive_interval(Duration::from_secs(30));
            let connection = server.serve_connection(io, service);
            serve_until_goodbye(connection, stay, since, |connection| {
                connection.graceful_shutdown();
            })
            .await
        } else {
            let mut server = server::conn::http1::Builder::new();
            server.timer(TokioTimer::new()).max_buf_size(LONGEST_HEAD);
            let connection = server.serve_connection(io, service).with_upgrades();
            serve_until_goodbye(connection, stay, since, |connection| {
                connection.graceful_shutdown();
            })
            .await
        }
    }

    /// Serves a connection of `cloudflared`. TLS has ended at Cloudflare, and the requests of many
    /// visitors come on it one after another. `own` answers what is meant for evapod itself.
    pub async fn serve_cloudflared<IO>(
        &self,
        io: IO,
        find: impl Fn(&str) -> Option<Arc<Site>>,
        room: &Arc<WaitingRoom>,
        own: impl Fn(&Request<Incoming>) -> Option<String>,
    ) -> anyhow::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let out = CancellationToken::new();
        let service = service_fn(|request: Request<Incoming>| {
            let own = own(&request).map(|text| answer_with(StatusCode::OK, text));
            let host = request_host(request.uri(), request.headers());
            let site = host.and_then(|host| find(&host));
            let (proxy, room, out) = (self.clone(), room.clone(), out.clone());
            async move {
                Ok::<_, Infallible>(match (own, site) {
                    (Some(own), _) => own,
                    (None, None) => message(StatusCode::NOT_FOUND),
                    (None, Some(site)) => {
                        proxy.counts.since_start.fetch_add(1, Ordering::Relaxed);
                        let from = headers::from_cloudflare(request.headers());
                        let Some((address, scheme)) = from else {
                            warn!(
                                "refused a request without the visitor's address: it did not come from \
                                 Cloudflare, or a rule there removes CF-Connecting-IP"
                            );
                            return Ok(message(StatusCode::FORBIDDEN));
                        };
                        let visitor = Visitor::of_request(address, scheme, room, out);
                        proxy.answer(request, &visitor, &site, None).await
                    }
                })
            }
        });
        let mut server = server::conn::http1::Builder::new();
        // `cloudflared` keeps idle connections and closes them itself. If this side did, a request could
        // race with it.
        server.header_read_timeout(None).max_buf_size(ORIGIN_CHUNK);
        let connection = server.serve_connection(TokioIo::new(io), service);
        tokio::select! {
            served = connection.with_upgrades() => served.map_err(|error| anyhow::anyhow!(error)),
            () = out.cancelled() => bail!("the memory for waiting data is full, or nothing moved for too long"),
        }
    }

    async fn answer(
        &self,
        mut request: Request<Incoming>,
        visitor: &Arc<Visitor>,
        site: &Site,
        open: Option<leaving::Request>,
    ) -> Response<Body> {
        // A browser may reuse an HTTP/2 connection for another name on the same certificate. That
        // name can have another agent, so 421 sends it to a connection of its own.
        if request_host(request.uri(), request.headers()).as_ref() != Some(&site.hostname) {
            return message(StatusCode::MISDIRECTED_REQUEST);
        }
        // It asks a proxy for a way to somewhere else, and the origin would not see the path.
        if request.method() == Method::CONNECT {
            return message(StatusCode::METHOD_NOT_ALLOWED);
        }
        if let Some(shared) = &site.shared {
            let (method, path) = (request.method().clone(), request.uri().path().to_owned());
            let visit = shared.check(&site.hostname, &method, &path, request.headers_mut());
            match (visit, shared) {
                (Visit::Refused(why), _) => {
                    return tell_nobody(answer_with(StatusCode::FORBIDDEN, why.into()));
                }
                (Visit::Link, Shared::WithLink(key)) => return key.welcome().map(|()| no_body()),
                _ => {}
            }
        }
        let Some(place) = self.underway.enter(visitor.address()) else {
            debug!(address = %visitor.address(), "refused a request: too many are under way");
            return message(StatusCode::SERVICE_UNAVAILABLE);
        };
        match self.forward(request, visitor, site, open, place).await {
            Ok(Some(response)) => response,
            Ok(None) => message(StatusCode::NOT_FOUND),
            Err(error) => {
                debug!(
                    hostname = site.hostname,
                    error = format!("{error:#}"),
                    "the origin failed"
                );
                message(StatusCode::BAD_GATEWAY)
            }
        }
    }

    async fn forward(
        &self,
        mut request: Request<Incoming>,
        visitor: &Arc<Visitor>,
        site: &Site,
        mut open: Option<leaving::Request>,
        place: Place,
    ) -> anyhow::Result<Option<Response<Body>>> {
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str());
        let ingress = site.ingress();
        let Some(origin) = ingress.origin(request.uri().path()) else {
            return Ok(None);
        };
        *request.uri_mut() = http::Uri::builder()
            .scheme(Scheme::HTTP)
            .authority(origin.authority().clone())
            .path_and_query(path)
            .build()?;

        let wants_events = is_for_events(&request);
        let websocket = headers::wants_websocket(request.headers());
        let visitor_side = websocket.then(|| hyper::upgrade::on(&mut request));
        if !visitor.is_request() {
            headers::remove_cloudflares(request.headers_mut());
        }
        headers::rewrite_request(
            request.headers_mut(),
            visitor.address(),
            visitor.scheme(),
            &site.hostname,
            websocket,
        );
        let length = request.body().size_hint().exact();
        headers::set_length(request.headers_mut(), length);
        let is_h2 = request.version() == Version::HTTP_2;
        *request.version_mut() = Version::HTTP_11;
        let request = request.map(|body| {
            if (is_h2 || visitor.is_request()) && !body.is_end_stream() {
                Passing::upload(visitor.clone(), body).boxed()
            } else {
                body.boxed()
            }
        });

        let asked = origin.asked(&site.hostname);
        let (mut response, connection) = if request.body().is_end_stream() {
            let response = self.origins.request(request).await;
            let response = response
                .map_err(anyhow::Error::from)
                .inspect_err(|error| origin.failed(&site.hostname, error))?;
            (response, None)
        } else {
            let connected = origin.connect().await;
            let tcp = connected.inspect_err(|error| origin.failed(&site.hostname, error))?;
            let answered = upload(request, tcp).await.inspect_err(|error| {
                if !is_from_visitor(error) {
                    origin.failed(&site.hostname, error);
                }
            });
            let (response, connection) = answered?;
            (response, Some(connection))
        };
        asked.answered();
        let switched = response.status() == StatusCode::SWITCHING_PROTOCOLS;
        if switched {
            let visitor_side = visitor_side.context("the origin switched protocols unasked")?;
            let origin_side = hyper::upgrade::on(&mut response);
            let (visitor, stay) = (visitor.clone(), open.map(|open| open.stay().clone()));
            if let Some(stay) = &stay {
                stay.switches();
            }
            // `serve` ends with the switch, so this has to look after the cut itself.
            tokio::spawn(async move {
                let _place = place;
                let leaves = async {
                    match &stay {
                        Some(stay) => stay.socket_ends().await,
                        None => std::future::pending().await,
                    }
                };
                let copy = async {
                    let (Ok(visitor), Ok(origin)) = tokio::join!(visitor_side, origin_side) else {
                        return;
                    };
                    let (mut visitor, mut origin) = (TokioIo::new(visitor), TokioIo::new(origin));
                    let _ = tokio::io::copy_bidirectional(&mut visitor, &mut origin).await;
                };
                tokio::select! {
                    () = copy => {}
                    reason = visitor.cut() => debug!(reason, "cut a WebSocket"),
                    () = leaves => debug!("cut a WebSocket: this agent is leaving"),
                }
            });
            headers::rewrite_response(response.headers_mut(), true);
            *response.version_mut() = Version::default();
            return Ok(Some(response.map(BodyExt::boxed)));
        }
        headers::rewrite_response(response.headers_mut(), false);
        *response.version_mut() = Version::default();
        if wants_events && is_of_events(response.headers()) {
            response.extensions_mut().insert(Events);
            if let Some(open) = &mut open {
                open.becomes_stream();
            }
        }
        Ok(Some(response.map(|body| {
            if body.is_end_stream() {
                body.boxed()
            } else {
                Passing::answer(visitor.clone(), body, (connection, place, open)).boxed()
            }
        })))
    }
}

/// Sends a request with a body on a connection of its own, which ends together with the request. One
/// from the pool would stay as long as the origin does not read, with all the data it holds, also
/// after the visitor has left. The answer ends when the connection is dropped.
async fn upload(
    mut request: Request<Body>,
    tcp: TcpStream,
) -> anyhow::Result<(Response<Incoming>, AbortOnDropHandle<hyper::Result<()>>)> {
    let path = request.uri().path_and_query().cloned();
    *request.uri_mut() = path.context("a request without a path")?.into();
    tcp.set_nodelay(true)?;
    let socket = SockRef::from(&tcp);
    socket.set_recv_buffer_size(ORIGIN_BUFFER as usize)?;
    socket.set_send_buffer_size(ORIGIN_BUFFER as usize)?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(ORIGIN_CHUNK)
        .handshake(TokioIo::new(tcp))
        .await?;
    let connection = AbortOnDropHandle::new(tokio::spawn(connection));
    let response = sender.send_request(request).await?;
    Ok((response, connection))
}

/// The rest of the body did not come, for example because the visitor left.
fn is_from_visitor(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<hyper::Error>();
    error.is_some_and(hyper::Error::is_user)
}

/// Marks an answer that is a stream of events.
#[derive(Clone)]
struct Events;

/// Marks an answer that does not come from the origin.
#[derive(Clone)]
struct Own;

fn no_body() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn message(status: StatusCode) -> Response<Body> {
    answer_with(status, format!("{status}\n"))
}

fn answer_with(status: StatusCode, text: String) -> Response<Body> {
    let body = Full::from(text).map_err(|never| match never {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    response.extensions_mut().insert(Own);
    let text = http::HeaderValue::from_static("text/plain; charset=utf-8");
    response.headers_mut().insert(CONTENT_TYPE, text);
    response
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};
    use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::Instant,
    };

    use super::*;
    use crate::{
        config::{CertificateConfig, CertificateFiles},
        leaving::{GOODBYE, IDLE, Leaving},
        transport::{self, crypto_provider},
    };

    /// A visitor over a line that holds `room` bytes, after its handshake.
    async fn visit(
        protocol: &str,
        room: usize,
    ) -> (
        tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
        AbortOnDropHandle<anyhow::Result<()>>,
        Leaving,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let files = CertificateFiles {
            cert_file: dir.path().join("a.pem"),
            key_file: dir.path().join("a.key"),
        };
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(["a.example".to_owned()]).unwrap();
        std::fs::write(&files.cert_file, params.self_signed(&key).unwrap().pem()).unwrap();
        std::fs::write(&files.key_file, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let private = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&files.key_file, private).unwrap();
        }
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(transport::read_certificates(&files.cert_file).unwrap());
        let site = TlsSite::new(&SiteConfig {
            hostname: "a.example".into(),
            certificate: CertificateConfig::Files(files),
            rules: vec![],
            shared: None,
        });

        let (near, far) = duplex(room);
        let visitor = Visitor::new([192, 0, 2, 1].into(), WaitingRoom::new(1 << 30), 1 << 20);
        let proxy = Proxy::new(RequestLimit::default());
        let leaving = Leaving::default();
        let (stay, site) = (leaving.arrives(), site.unwrap().into());
        let served = tokio::spawn(async move { proxy.serve(far, visitor, site, &stay).await });
        let served = AbortOnDropHandle::new(served);
        let mut client = ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![protocol.into()];
        let name = ServerName::try_from("a.example").unwrap();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        (client.connect(name, near).await.unwrap(), served, leaving)
    }

    /// How long a visitor may stay who sends `bytes` and then nothing. The time is not real.
    async fn stays(protocol: &str, bytes: &[u8]) -> Duration {
        let (mut tls, _served, _) = visit(protocol, 1 << 20).await;
        tls.write_all(bytes).await.unwrap();
        let start = Instant::now();
        let mut answer = Vec::new();
        let read = tls.read_to_end(&mut answer);
        timeout(Duration::from_secs(3600), read).await.ok();
        start.elapsed()
    }

    /// The end of an answer can wait behind TLS, where the server does not see it any more.
    #[tokio::test(start_paused = true)]
    async fn a_goodbye_does_not_cut_the_end_of_an_answer_that_nobody_has_read_yet() {
        let (mut tls, _served, leaving) = visit("http/1.1", 32).await;
        // The agent's handshake ends only when somebody reads its last words, and they do not fit in the line.
        let nothing = timeout(Duration::from_secs(1), tls.read(&mut [0])).await;
        assert!(nothing.is_err());
        let request = b"GET / HTTP/1.1\r\nhost: a.example\r\n\r\n";
        tls.write_all(request).await.unwrap();
        tls.flush().await.unwrap();
        leaving.begin();
        tokio::time::sleep(20 * GOODBYE).await;
        assert_eq!(leaving.under_way().requests, 1);
        let mut answer = String::new();
        let read = timeout(GOODBYE, tls.read_to_string(&mut answer)).await;
        read.expect("it does not end").unwrap();
        // It comes in pieces, and this is the last one.
        assert!(answer.ends_with("0\r\n\r\n"), "{answer}");
    }

    #[test]
    fn a_browsers_event_source_asks_for_events() {
        let request = |method: Method, accepts: &str| {
            let request = Request::builder().method(method).header(ACCEPT, accepts);
            is_for_events(&request.body(()).unwrap())
        };
        assert!(request(Method::GET, "text/event-stream"));
        // These take other answers too, and those have an end.
        assert!(!request(Method::GET, "text/html, text/event-stream"));
        assert!(!request(Method::GET, "*/*"));
        assert!(!request(Method::POST, "text/event-stream"));
    }

    #[test]
    fn an_answer_says_that_it_is_a_stream_of_events() {
        let answer = |kind: &'static str| {
            is_of_events(&HeaderMap::from_iter([(
                CONTENT_TYPE,
                kind.parse().unwrap(),
            )]))
        };
        assert!(answer("text/event-stream"));
        assert!(answer("Text/Event-Stream ; charset=utf-8"));
        assert!(!answer("application/json"));
        assert!(!is_of_events(&HeaderMap::new()));
    }

    /// Both can be there at the same moment. The visitor would have to ask again, and not every one does.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_has_arrived_is_answered_before_the_goodbye() {
        let request = b"GET / HTTP/1.1\r\nhost: a.example\r\n\r\n";
        // Without an order between the two, half of these would fail.
        for _ in 0..20 {
            let (mut tls, _served, leaving) = visit("http/1.1", 1 << 20).await;
            tls.write_all(request).await.unwrap();
            assert_ne!(tls.read(&mut [0; 4096]).await.unwrap(), 0);
            tokio::time::sleep(Duration::from_secs(1)).await;
            tls.write_all(request).await.unwrap();
            leaving.begin();
            let mut answer = Vec::new();
            tls.read_to_end(&mut answer).await.unwrap();
            assert!(answer.starts_with(b"HTTP/1.1 "), "{answer:?}");
        }
    }

    /// Everybody has a limited number of places, but nobody may keep them for nothing.
    #[tokio::test(start_paused = true)]
    async fn a_visitor_that_asks_nothing_has_to_go() {
        let request = b"GET / HTTP/1.1\r\nhost: a.example\r\n\r\n";
        for (protocol, bytes) in [
            ("http/1.1", &b""[..]),
            ("http/1.1", b"GET / HT"),
            ("http/1.1", request),
            ("h2", b""),
            ("h2", b"PRI * HTTP"),
            // The start of a connection, with empty settings, and then no request.
            (
                "h2",
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
            ),
        ] {
            let stayed = stays(protocol, bytes).await;
            assert!(
                stayed <= IDLE + GOODBYE + Duration::from_secs(1),
                "{protocol} {bytes:?}: {stayed:?}"
            );
        }
    }

    /// It has got the head of the answer, and answers every sign of life.
    #[tokio::test(start_paused = true)]
    async fn a_visitor_that_leaves_no_room_for_its_answer_has_to_go() {
        let (tls, _served, _) = visit("h2", 1 << 20).await;
        let (mut client, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(0)
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
        let start = Instant::now();
        let connection = tokio::spawn(connection);
        let request = Request::get("https://a.example/").body(Empty::<Bytes>::new());
        let answer = client.send_request(request.unwrap()).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        let ended = timeout(Duration::from_secs(3600), connection).await;
        ended.expect("it stays").unwrap().ok();
        let stayed = start.elapsed();
        assert!(
            stayed <= IDLE + GOODBYE + Duration::from_secs(1),
            "{stayed:?}"
        );
        drop(answer);
    }

    /// The time stands still while anybody works, so this is a connection that ends at once.
    #[tokio::test(start_paused = true)]
    async fn a_visitor_that_speaks_another_version_than_agreed_has_to_go() {
        let start_of_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
        let request = b"GET / HTTP/1.1\r\nhost: a.example\r\n\r\n";
        for (protocol, bytes) in [("http/1.1", &start_of_h2[..]), ("h2", request)] {
            let stayed = stays(protocol, bytes).await;
            assert!(
                stayed < Duration::from_secs(1),
                "{protocol} {bytes:?}: {stayed:?}"
            );
        }
    }

    /// Otherwise the log blames the web server for somebody who closed the browser.
    #[tokio::test]
    async fn an_upload_that_the_visitor_breaks_off_is_not_the_web_servers_fault() {
        let fails = async |body: Body| {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let request = Request::post(format!("http://{address}/")).header("content-length", "9");
            let origin = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                // Nothing arrives when the body fails before the head was sent.
                let _ = stream.read(&mut [0; 1024]).await;
            };
            let tcp = TcpStream::connect(address).await.unwrap();
            let (answer, ()) = tokio::join!(upload(request.body(body).unwrap(), tcp), origin);
            answer.err().unwrap()
        };
        let whole = Full::from("123456789").map_err(|never| match never {});
        let closed = fails(whole.boxed()).await;
        assert!(!is_from_visitor(&closed));
        // A body from a visitor fails with the same kind of error.
        let left = futures_util::stream::iter([
            Ok(hyper::body::Frame::data(Bytes::from("1234"))),
            Err(closed.downcast().unwrap()),
        ]);
        let left = http_body_util::StreamBody::new(left);
        assert!(is_from_visitor(&fails(BodyExt::boxed(left)).await));
    }
}
