//! A gateway, an agent, an origin and a visitor in one process, on loopback.

use std::{
    collections::HashSet,
    convert::Infallible,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use evapod_core::{
    agent,
    certs::CertificateState,
    config::{
        AcmeConfig, AgentConfig, AllowedAgent, BandwidthConfig, CertificateConfig,
        CertificateFiles, Connections, ConnectorConfig, EvapodConfig, GatewayAddress,
        GatewayConfig, GatewayRelayConfig, IngressConfig, JoinConfig, LimitsConfig, SiteConfig,
        TransportSettings,
    },
    connector::{Status, Stop},
    files,
    gateway::Gateway,
    join, keys,
    link::{LinkKey, Shared},
    reload::Reload,
    state::State,
    status::{self, AgentReport, Report},
    transport::{self, Closed, Connection, Endpoint, PeerKey, RelayUrl, Way},
    wire,
};
use futures_util::StreamExt;
use http::{Request, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;

const SITE: &str = "app.example.com";
/// More than every buffer between the origin and a visitor can hold.
const LARGE: usize = 64 << 20;
const PATIENCE: Duration = Duration::from_secs(30);

struct Lab {
    dir: tempfile::TempDir,
    origin: SocketAddr,
    gateway_id: PeerKey,
    agent_id: PeerKey,
}

struct RunningAgent {
    status: watch::Receiver<Status>,
    stop: Stop,
    task: JoinHandle<anyhow::Result<()>>,
    /// What it finds when it reads its configuration again. `None` stands for a file that is no TOML.
    file: Arc<Mutex<Option<EvapodConfig>>>,
    reload: Reload,
}

impl RunningAgent {
    fn change(&self, config: Option<EvapodConfig>) {
        *self.file.lock().unwrap() = config;
        self.reload.ask();
    }

    async fn until(&mut self, wanted: Status) {
        let reached = self.status.wait_for(|status| *status == wanted);
        timeout(PATIENCE, reached).await.unwrap().unwrap();
    }

    async fn stop(self) {
        self.stop.at_once();
        self.ended().await;
    }

    /// Returns when the agent has ended by itself, and says how long that took.
    async fn ended(self) -> Duration {
        let start = std::time::Instant::now();
        let ended = timeout(PATIENCE + Duration::from_secs(10), self.task).await;
        ended.expect("the agent does not end").unwrap().unwrap();
        start.elapsed()
    }
}

fn write_certificates(dir: &Path, hosts: &[&str]) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new([]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fs::write(dir.join("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    for host in hosts {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new([host.to_string()]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        fs::write(dir.join(format!("{host}.pem")), cert.pem()).unwrap();
        let path = dir.join(format!("{host}.key"));
        fs::write(&path, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

/// Bodies that end when the origin wants, and the ones that have no end.
type OriginBody = BoxBody<Bytes, Infallible>;

/// Answers with the request's headers, one per line, or what the path asks for.
async fn origin() -> SocketAddr {
    let socket = small_socket().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1024).unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async move {
                let mut text = format!("path: {}\n", request.uri());
                for (name, value) in request.headers() {
                    text += &format!("{name}: {}\n", value.to_str().unwrap());
                }
                if request.uri().path() == "/public/stuck" {
                    // Takes the request, or the switch to a WebSocket, and reads no further.
                    if !request.headers().contains_key("upgrade") {
                        std::future::pending::<()>().await;
                    }
                    tokio::spawn(async move {
                        let _open = hyper::upgrade::on(request).await;
                        std::future::pending::<()>().await;
                    });
                    let response = http::Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "upgrade")
                        .header("upgrade", "websocket");
                    return Ok(response.body(Empty::new().boxed()).unwrap());
                }
                if request.uri().path() == "/public/large" {
                    text = "x".repeat(LARGE);
                }
                if let Some(size) = request.uri().path().strip_prefix("/public/sized/") {
                    text = "x".repeat(size.parse().unwrap());
                }
                if request.uri().path() == "/public/events" {
                    let first = futures_util::stream::iter([Ok(Frame::data("data: 1\n\n".into()))]);
                    let events = first.chain(futures_util::stream::pending());
                    let response = http::Response::builder()
                        .header("content-type", "text/event-stream; charset=utf-8");
                    return Ok(response
                        .body(BodyExt::boxed(StreamBody::new(events)))
                        .unwrap());
                }
                if request.uri().path() == "/public/count" {
                    let body = request.into_body().collect().await;
                    text = format!("received {}", body.map_or(0, |body| body.to_bytes().len()));
                }
                let body: OriginBody = Full::<Bytes>::from(text).boxed();
                Ok::<_, Infallible>(http::Response::new(body))
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            );
        }
    });
    address
}

/// A panic in a task of the gateway or the agent ends only that task, and no test would notice.
fn no_panic_goes_unseen() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let print = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            print(panic);
            let in_a_test = |place: &std::panic::Location| place.file().contains("end_to_end");
            if !panic.location().is_some_and(in_a_test) {
                std::process::abort();
            }
        }));
    });
}

/// A test that fails shows what the gateway and the agent said. Some fail only on machines that nobody sits at.
fn show_the_log_of_a_failure() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(format!(
            "evapod_core=debug,{}",
            transport::CONNECTION_EVENTS
        ))
        .with_ansi(false)
        .with_test_writer()
        .try_init();
}

impl Lab {
    async fn new() -> Self {
        no_panic_goes_unseen();
        show_the_log_of_a_failure();
        let dir = tempfile::tempdir().unwrap();
        write_certificates(dir.path(), &[SITE, "localhost"]);
        Self {
            origin: origin().await,
            gateway_id: keys::create(&dir.path().join("gateway.key")).unwrap(),
            agent_id: keys::create(&dir.path().join("agent.key")).unwrap(),
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn certificate(&self, host: &str) -> CertificateFiles {
        CertificateFiles {
            cert_file: self.path(&format!("{host}.pem")),
            key_file: self.path(&format!("{host}.key")),
        }
    }

    fn gateway_config(&self) -> GatewayConfig {
        GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            quic_listen: "127.0.0.1:0".parse().unwrap(),
            redirect_listen: None,
            secret_key_file: self.path("gateway.key"),
            status_socket: None,
            relay: None,
            join: None,
            limits: LimitsConfig::default(),
            transport: TransportSettings::default(),
            agents: vec![AllowedAgent {
                key: self.agent_id,
                hostnames: vec![SITE.into()],
            }],
        }
    }

    fn agent_config(&self, gateway: &Gateway) -> EvapodConfig {
        EvapodConfig {
            secret_key_file: self.path("agent.key"),
            status_socket: None,
            gateway: GatewayAddress {
                id: self.gateway_id,
                addresses: gateway
                    .quic_addresses()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                relay_url: None,
                relay_ca_file: None,
            },
            connections: Connections::default(),
            waiting_bytes: None,
            max_requests_per_address: Default::default(),
            bandwidth: BandwidthConfig::default(),
            transport: TransportSettings::default(),
            sites: vec![SiteConfig {
                hostname: SITE.into(),
                certificate: CertificateConfig::Files(self.certificate(SITE)),
                rules: vec![IngressConfig {
                    path: "/public".into(),
                    origin: format!("http://{}", self.origin),
                }],
                shared: None,
            }],
            keep_trying: None,
        }
    }

    fn run_agent(&self, config: EvapodConfig) -> RunningAgent {
        let (sender, status) = watch::channel(Status::Connecting);
        let stop = Stop::default();
        let file = Arc::new(Mutex::new(Some(config.clone())));
        let read = file.clone();
        let reload = Reload::new(move || match &*read.lock().unwrap() {
            Some(config) => Ok(ConnectorConfig::Evapod(config.clone())),
            None => anyhow::bail!("agent.toml is not valid"),
        });
        RunningAgent {
            status,
            stop: stop.clone(),
            task: tokio::spawn(agent::run(config, sender, stop, reload.clone())),
            file,
            reload,
        }
    }

    async fn handshake(
        &self,
        gateway: SocketAddr,
        server_name: &str,
    ) -> anyhow::Result<TlsStream<TcpStream>> {
        self.handshake_for(gateway, server_name, "http/1.1").await
    }

    async fn handshake_for(
        &self,
        gateway: SocketAddr,
        server_name: &str,
        protocol: &str,
    ) -> anyhow::Result<TlsStream<TcpStream>> {
        let socket = small_socket()?;
        let tcp = socket.connect(gateway).await?;
        self.handshake_over(tcp, server_name, protocol).await
    }

    async fn handshake_over(
        &self,
        tcp: TcpStream,
        server_name: &str,
        protocol: &str,
    ) -> anyhow::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(transport::read_certificates(&self.path("ca.pem"))?);
        let mut config = ClientConfig::builder_with_provider(transport::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![protocol.into()];
        let name = ServerName::try_from(server_name.to_owned())?;
        Ok(TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?)
    }

    /// One request on a new connection. An error means that there was no TLS connection.
    async fn visit(
        &self,
        gateway: SocketAddr,
        server_name: &str,
        request: http::request::Builder,
    ) -> anyhow::Result<(StatusCode, String)> {
        let tls = self.handshake(gateway, server_name).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(connection);
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        Ok((status, String::from_utf8(body.to_vec())?))
    }
}

fn get(path: &str) -> http::request::Builder {
    Request::get(path).header("host", SITE)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_reaches_the_origin_and_only_what_the_rules_name() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    let request = get("/public/page?q=1")
        .header("x-forwarded-for", "10.0.0.1")
        .header("cf-connecting-ip", "10.0.0.1");
    let (status, seen) = lab.visit(address, SITE, request).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(seen.contains("path: /public/page?q=1\n"), "{seen}");
    assert!(seen.contains("x-forwarded-for: 127.0.0.1\n"), "{seen}");
    assert!(seen.contains("x-forwarded-proto: https\n"), "{seen}");
    assert!(!seen.contains("10.0.0.1"), "{seen}");

    let (status, _) = lab.visit(address, SITE, get("/private")).await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);

    let other_host = Request::get("/public").header("host", "other.example.com");
    let (status, _) = lab.visit(address, SITE, other_host).await.unwrap();
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let error = lab
        .visit(address, "other.example.com", get("/public"))
        .await;
    let error = error.unwrap_err().to_string();
    assert!(
        error.contains("UnrecognizedName") || error.contains("UnrecognisedName"),
        "{error}"
    );

    agent.stop().await;
    gateway.shutdown().await;
}

/// The origin answers with what it sees, so an answer without `path:` did not come from there.
#[tokio::test(flavor = "multi_thread")]
async fn only_visitors_with_the_link_reach_the_origin() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    let link = LinkKey::generate().unwrap();
    config.sites[0].shared = Some(Shared::WithLink(link.clone()));
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    let websocket = |request: http::request::Builder| {
        request
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
    };
    for request in [
        get("/public/page"),
        get("/public/page").header("cookie", "__Host-evapod=guess"),
        get("/private"),
        get("/.evapod/guess"),
        get("/.evapod/"),
        websocket(get("/public/stuck")),
        get("/public/page").method("POST"),
    ] {
        let (status, text) = lab.visit(address, SITE, request).await.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
        assert!(!text.contains("path:"), "{text}");
    }

    let tls = lab.handshake(address, SITE).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    // Programs that send messages add such things to a link.
    let opened = get(&format!("{}?from=chat", link.path()));
    let opened = opened.body(Empty::<Bytes>::new()).unwrap();
    let opened = sender.send_request(opened).await.unwrap();
    assert_eq!(opened.status(), StatusCode::SEE_OTHER);
    assert_eq!(opened.headers()["location"], "/");
    let cookie = opened.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let key = cookie.split_once('=').unwrap().1;

    let request = get("/public/page").header("cookie", format!("a=1; {cookie}; b=2"));
    let (status, seen) = lab.visit(address, SITE, request).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(seen.contains("cookie: a=1; b=2\n"), "{seen}");
    assert!(!seen.contains(key), "{seen}");
    let request = websocket(get("/public/stuck")).header("cookie", cookie);
    let request = request.header("origin", "https://other.example.com");
    let (status, _) = lab.visit(address, SITE, request).await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let request = websocket(get("/public/stuck")).header("cookie", cookie);
    let (status, _) = lab.visit(address, SITE, request).await.unwrap();
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);

    agent.stop().await;
    gateway.shutdown().await;
}

/// The end of a visitor's stream comes together with its last bytes then. With an earlier version the
/// agent's connection kept something of about every second one, for good.
#[tokio::test(flavor = "multi_thread")]
async fn visitors_that_say_goodbye_leave_nothing_behind() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    for _ in 0..100 {
        let tls = lab.handshake(gateway.visitor_address(), SITE).await;
        let mut tls = tls.unwrap();
        tls.shutdown().await.unwrap();
        let _ = tls.read(&mut [0; 16]).await;
    }
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_sends_nothing_is_cut_off() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    // Only here: a busy machine can need longer than this for an honest visitor's first message.
    config.limits.hello_timeout_ms = 300;
    let gateway = Gateway::start(config).await.unwrap();
    for start in [b"".as_slice(), &[22, 3, 1, 2, 0, 1]] {
        let mut stream = TcpStream::connect(gateway.visitor_address()).await.unwrap();
        stream.write_all(start).await.unwrap();
        let closed = timeout(Duration::from_secs(5), stream.read(&mut [0; 16])).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_key_is_refused_for_good() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    keys::create(&lab.path("stranger.key")).unwrap();
    let mut config = lab.agent_config(&gateway);
    config.secret_key_file = lab.path("stranger.key");
    let agent = lab.run_agent(config);
    let result = timeout(PATIENCE, agent.task).await.unwrap().unwrap();
    assert!(result.unwrap_err().to_string().contains("does not allow"));
    assert!(gateway.served().is_empty());
    gateway.shutdown().await;
}

/// A service would start it again and again, so there it stays and goes on asking.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_agent_that_keeps_trying_comes_back_with_its_right() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    // It begins with much shorter pauses, so a short mistake at the gateway does not cost an hour.
    config.keep_trying = Some(Duration::from_secs(3600));
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;

    gateway.allow(&[]).await.unwrap();
    until_agent_says(&lab, |report| {
        report.links.is_empty() && report.health.problem.as_deref().is_some_and(is_refusal)
    })
    .await;
    gateway.allow(&lab.gateway_config().agents).await.unwrap();
    until_agent_says(&lab, |report| {
        report.links.len() == 4 && report.health.problem.is_none()
    })
    .await;
    let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
    assert_eq!(visit.await.unwrap().0, StatusCode::OK);
    agent.stop().await;
    gateway.shutdown().await;
}

fn is_refusal(problem: &str) -> bool {
    problem.contains("does not allow") && problem.contains("a new code")
}

/// Asks as `evapod status` does.
async fn until_agent_says(lab: &Lab, wanted: impl Fn(&AgentReport) -> bool) {
    let says = async {
        loop {
            if let Ok(Report::Agent(report)) = ask(lab, "agent.key").await
                && wanted(&report)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, says).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rights_change_without_a_restart() {
    let lab = Lab::new().await;
    let config = lab.gateway_config();
    let allowed = config.agents.clone();
    let gateway = Gateway::start(config).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let mut visitor = lab
        .handshake(gateway.visitor_address(), SITE)
        .await
        .unwrap();
    let mut other_names = allowed.clone();
    other_names[0].hostnames = vec!["other.example.com".into()];
    let served = async |names: &[&str]| {
        let reached = timeout(PATIENCE, async {
            while gateway.served() != names {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        reached.await.unwrap();
    };

    // An invalid list changes nothing, and neither does the same one again.
    let mut invalid = allowed.clone();
    invalid[0].hostnames.push("Not.Lower.Case".into());
    assert!(gateway.allow(&invalid).await.is_err());
    gateway.allow(&allowed).await.unwrap();
    let request = format!("GET /public HTTP/1.1\r\nhost: {SITE}\r\n\r\n");
    visitor.write_all(request.as_bytes()).await.unwrap();
    assert!(visitor.read(&mut [0; 1024]).await.unwrap() > 0);

    // The name goes away at once, and comes back without anybody touching the agent.
    gateway.allow(&other_names).await.unwrap();
    assert!(gateway.served().is_empty());
    let cut = timeout(PATIENCE, visitor.read(&mut [0; 1024])).await;
    assert!(!matches!(cut.unwrap(), Ok(length) if length > 0));
    gateway.allow(&allowed).await.unwrap();
    served(&[SITE]).await;
    let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
    assert_eq!(visit.await.unwrap().0, StatusCode::OK);

    // A revoked key is cut off for good.
    gateway.allow(&[]).await.unwrap();
    assert!(gateway.served().is_empty());
    let result = timeout(PATIENCE, agent.task).await.unwrap().unwrap();
    assert!(result.unwrap_err().to_string().contains("does not allow"));
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_does_not_get_a_name_of_somebody_else() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    keys::create(&lab.path("other.key")).unwrap();
    let other = keys::load(&lab.path("other.key")).unwrap().public();
    config.agents.push(AllowedAgent {
        key: other,
        hostnames: vec!["other.example.com".into()],
    });
    let gateway = Gateway::start(config).await.unwrap();
    // Known to the gateway, but not for this site.
    let mut config = lab.agent_config(&gateway);
    config.secret_key_file = lab.path("other.key");
    let mut agent = lab.run_agent(config);
    agent.until(Status::Waiting).await;
    assert!(gateway.served().is_empty());
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_keeps_as_many_connections_as_configured() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    config.connections = Connections::try_from(3).unwrap();
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    timeout(PATIENCE, async {
        while gateway.connections(SITE) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Two full rounds.
    for _ in 0..6 {
        let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
        assert_eq!(visit.await.unwrap().0, StatusCode::OK);
    }
    agent.stop().await;
    timeout(PATIENCE, async {
        while gateway.connections(SITE) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registration_that_fails_halfway_leaves_nothing_behind() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let key = keys::load(&lab.path("agent.key")).unwrap();
    let endpoint = Endpoint::dialing(key, None, &TransportSettings::default())
        .await
        .unwrap();
    let connection = endpoint
        .connect(lab.gateway_id, gateway.quic_addresses(), None)
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open().await.unwrap();
    // It asks and refuses to hear the answer, so the gateway fails after it has added the name.
    recv.stop(0);
    let request = serde_json::json!({ "hostnames": [SITE], "run": 1 });
    wire::write_message(&mut send, &request).await.unwrap();
    // The gateway lets go of the connection only when nothing holds it any more.
    timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the gateway still holds the connection");
    assert!(gateway.served().is_empty());
    endpoint.close().await;
    gateway.shutdown().await;
}

/// It could fill the gateway's memory with streams that nobody reads.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_cannot_open_streams_without_end() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let key = keys::load(&lab.path("agent.key")).unwrap();
    let endpoint = Endpoint::dialing(key, None, &TransportSettings::default())
        .await
        .unwrap();
    let connection = endpoint
        .connect(lab.gateway_id, gateway.quic_addresses(), None)
        .await
        .unwrap();
    let mut streams = vec![connection.open().await.unwrap()];
    let request = serde_json::json!({ "hostnames": [SITE], "run": 1 });
    let (send, recv) = &mut streams[0];
    wire::write_message(send, &request).await.unwrap();
    let answer: wire::Registered = wire::read_message(recv).await.unwrap();
    assert_eq!(answer.accepted, [SITE]);
    // The library lets it open another one only when the first has ended.
    streams.clear();
    let another = timeout(PATIENCE, connection.open()).await.unwrap();
    let (mut send, _recv) = another.unwrap();
    send.write_all(b"more").await.unwrap();
    assert!(is_unexpected(&connection).await);
    endpoint.close().await;
    gateway.shutdown().await;
}

/// Whether the gateway has closed the connection of an agent that did something strange.
async fn is_unexpected(connection: &Connection) -> bool {
    let reason = timeout(PATIENCE, connection.closed()).await.unwrap();
    matches!(reason, Closed::ByPeer { code, .. } if code == u64::from(wire::close::UNEXPECTED))
}

/// The same words take visitors over both, so nobody would look for the reason here.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_on_every_address_takes_agents_over_ipv4_and_ipv6() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.quic_listen = "[::]:0".parse().unwrap();
    let gateway = Gateway::start(config).await.unwrap();
    for ip in [
        IpAddr::from(Ipv4Addr::LOCALHOST),
        Ipv6Addr::LOCALHOST.into(),
    ] {
        let mut config = lab.agent_config(&gateway);
        config.gateway.addresses = gateway
            .quic_addresses()
            .iter()
            .filter(|address| address.is_ipv4() == ip.is_ipv4())
            .map(|address| SocketAddr::new(ip, address.port()).to_string())
            .collect();
        assert_eq!(config.gateway.addresses.len(), 1, "{ip}");
        let mut agent = lab.run_agent(config);
        agent.until(Status::Connected).await;
        let (status, _) = lab
            .visit(gateway.visitor_address(), SITE, get("/public"))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{ip}");
        agent.stop().await;
    }
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_comes_back_after_the_gateway_restarts() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    let gateway = Gateway::start(config.clone()).await.unwrap();
    config.listen = gateway.visitor_address();
    config.quic_listen = gateway.quic_addresses()[0];
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;

    gateway.shutdown().await;
    agent.until(Status::Waiting).await;
    // The transport lets go of the UDP port a few milliseconds after it has closed. That matters
    // only here, where both gateways are one process.
    let gateway = timeout(PATIENCE, async {
        loop {
            match Gateway::start(config.clone()).await {
                Ok(gateway) => break gateway,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    });
    let gateway = gateway.await.unwrap();
    agent.until(Status::Connected).await;
    let (status, _) = lab
        .visit(gateway.visitor_address(), SITE, get("/public"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    agent.stop().await;
    gateway.shutdown().await;
}

/// A gateway with a relay, and the configuration of an agent that knows only that relay.
async fn relay_only(lab: &Lab) -> (Gateway, EvapodConfig) {
    let certificate = CertificateConfig::Files(lab.certificate("localhost"));
    let (_, gateway, config) = relay_only_with(lab, |_| certificate).await;
    (gateway, config)
}

/// The relay's certificate may depend on its port. The first value is for starting the gateway again.
async fn relay_only_with(
    lab: &Lab,
    certificate: impl FnOnce(u16) -> CertificateConfig,
) -> (GatewayConfig, Gateway, EvapodConfig) {
    // The relay's URL is part of the configuration, so its port must be known first.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let url: RelayUrl = format!("https://localhost:{port}").parse().unwrap();
    let mut config = lab.gateway_config();
    config.listen.set_port(port);
    config.relay = Some(GatewayRelayConfig {
        url: url.clone(),
        certificate: certificate(port),
        ca_file: Some(lab.path("ca.pem")),
    });
    let gateway_config = config.clone();
    let gateway = Gateway::start(config).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    config.gateway.addresses.clear();
    config.gateway.relay_url = Some(url);
    config.gateway.relay_ca_file = Some(lab.path("ca.pem"));
    (gateway_config, gateway, config)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_knows_only_the_relay_connects() {
    let lab = Lab::new().await;
    let (gateway, config) = relay_only(&lab).await;
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let (status, _) = lab
        .visit(gateway.visitor_address(), SITE, get("/public"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    agent.stop().await;
    gateway.shutdown().await;
}

/// The authority is not there, so the order fails. That it was placed at all shows that the gateway
/// answered its own check: before that it orders nothing.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_gets_the_certificate_of_its_relay_itself() {
    let lab = Lab::new().await;
    let folder = lab.path("acme");
    let (gateway_config, gateway, agent_config) = relay_only_with(&lab, |port| {
        CertificateConfig::Acme(AcmeConfig {
            directory_url: "https://127.0.0.1:1/dir".into(),
            cache_dir: folder.clone(),
            ca_file: None,
            check_address: Some(([127, 0, 0, 1], port).into()),
        })
    })
    .await;
    let relay = async || {
        let answer = status::ask(&lab.path("gateway.sock")).await.ok()?;
        let Report::Gateway(report) = answer else {
            panic!("not a gateway");
        };
        report.relay
    };
    let ordered = async {
        loop {
            if let Some(relay) = relay().await
                && let CertificateState::Problem(problem) = relay.certificate
            {
                break problem;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let problem = timeout(PATIENCE, ordered).await.unwrap();
    let expected = "cannot talk to the certificate authority";
    assert!(problem.contains(expected), "{problem}");
    // Until there is one, whoever comes is told so.
    let refused = lab.handshake(gateway.visitor_address(), "localhost").await;
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("InternalError"), "{refused}");
    gateway.shutdown().await;

    // As if the order had worked before a restart.
    let kept = fs::read_dir(&folder).unwrap().next().unwrap().unwrap();
    let kept = kept.path().join("localhost.pem");
    let read = |name| fs::read_to_string(lab.path(name)).unwrap();
    // Copied first, because that keeps others from reading it.
    fs::copy(lab.path("localhost.key"), &kept).unwrap();
    fs::write(&kept, read("localhost.key") + &read("localhost.pem")).unwrap();
    let gateway = Gateway::start(gateway_config).await.unwrap();
    let mut agent = lab.run_agent(agent_config);
    agent.until(Status::Connected).await;
    let relay = relay().await.unwrap();
    assert_eq!(relay.hostname, "localhost");
    assert!(
        matches!(relay.certificate, CertificateState::Issued { .. }),
        "{relay:?}"
    );
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_serves_no_strangers() {
    let lab = Lab::new().await;
    let (gateway, mut config) = relay_only(&lab).await;
    keys::create(&lab.path("stranger.key")).unwrap();
    config.secret_key_file = lab.path("stranger.key");
    let mut agent = lab.run_agent(config);
    let connected = agent.status.wait_for(|status| *status == Status::Connected);
    assert!(timeout(Duration::from_secs(3), connected).await.is_err());
    // It is not even told that its key is unknown: the relay carries none of its packets, so the
    // gateway behind it never answers.
    assert!(!agent.task.is_finished());
    agent.stop().await;
    gateway.shutdown().await;
}

/// The relay carries nothing for a key without rights, so afterwards it only sees that nothing answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_agent_behind_the_relay_remembers_the_reason() {
    let lab = Lab::new().await;
    let (gateway, mut config) = relay_only(&lab).await;
    config.keep_trying = Some(Duration::from_secs(1));
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    gateway.allow(&[]).await.unwrap();
    until_agent_says(&lab, |report| {
        report.links.is_empty() && report.health.problem.as_deref().is_some_and(is_refusal)
    })
    .await;
    // Longer than a try takes until it gives up.
    let end = tokio::time::Instant::now() + Duration::from_secs(13);
    while tokio::time::Instant::now() < end {
        let Report::Agent(report) = ask(&lab, "agent.key").await.unwrap() else {
            panic!("not an agent");
        };
        let problem = report.health.problem.unwrap();
        assert!(is_refusal(&problem), "{problem}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    gateway.allow(&lab.gateway_config().agents).await.unwrap();
    agent.until(Status::Connected).await;
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_key_loses_the_relay_too() {
    let lab = Lab::new().await;
    let (gateway, config) = relay_only(&lab).await;
    let mut agent = lab.run_agent(config.clone());
    agent.until(Status::Connected).await;
    let allowed = lab.gateway_config().agents;
    gateway.allow(&[]).await.unwrap();
    // A lost connection shows after ten seconds. This is sooner, so it was told over the relay.
    let end = timeout(Duration::from_secs(8), agent.task).await;
    let error = end.unwrap().unwrap().unwrap_err().to_string();
    assert!(error.contains("does not allow"), "{error}");

    // Somebody with the key who does not go away when told to.
    gateway.allow(&allowed).await.unwrap();
    let url = config.gateway.relay_url.unwrap();
    let ca = config.gateway.relay_ca_file.unwrap();
    let relay = transport::Relay {
        url: &url,
        ca_file: Some(&ca),
    };
    let key = keys::load(&lab.path("agent.key")).unwrap();
    let settings = TransportSettings::default();
    let endpoint = Endpoint::dialing(key, Some(relay), &settings)
        .await
        .unwrap();
    let connect = async || {
        let connect = endpoint.connect(lab.gateway_id, [], Some(&url));
        timeout(Duration::from_secs(3), connect).await.ok()?.ok()
    };
    assert!(connect().await.is_some());

    gateway.allow(&[]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // While it was connected it may have learnt the gateway's own address. There it is let in just far
    // enough to be told that its key is unknown, and that says nothing about the relay.
    if let Some(connection) = connect().await {
        let way = connection.way();
        assert!(matches!(way, Some(Way::Direct(_))), "still let in: {way:?}");
        let end = timeout(PATIENCE, connection.closed()).await.unwrap();
        assert!(end.to_string().contains("not allowed"), "{end}");
    }
    endpoint.close().await;
    gateway.shutdown().await;
}

async fn ask(lab: &Lab, secret: &str) -> anyhow::Result<Report> {
    status::ask(&status::socket(None, &lab.path(secret))).await
}

#[tokio::test(flavor = "multi_thread")]
async fn both_sides_tell_how_they_are_doing() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    let mut other = config.sites[0].clone();
    other.hostname = "other.example.com".into();
    config.sites.push(other);
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    // All four connections, and the visitor below has left.
    let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
    assert_eq!(visit.await.unwrap().0, StatusCode::OK);
    let told = async {
        loop {
            let (a, g) = (ask(&lab, "agent.key").await, ask(&lab, "gateway.key").await);
            if let (Ok(Report::Agent(a)), Ok(Report::Gateway(g))) = (a, g)
                && a.links.len() == 4
                && g.agents[0].links.len() == 4
                && a.links.iter().all(|link| link.way.is_some())
                // The gateway may not know all of them: see `Connection::way`.
                && g.agents[0].links.iter().any(|link| link.way.is_some())
                && (a.visitors.now, g.visitors) == (0, 0)
            {
                return (a, g);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let (a, g) = timeout(PATIENCE, told).await.unwrap();
    assert_eq!(
        (a.health.state, a.health.problem),
        (Status::Connected, None)
    );
    assert_eq!((a.gateway, g.key), (gateway.id(), gateway.id()));
    let served: Vec<_> = a
        .sites
        .iter()
        .map(|site| (&*site.hostname, site.served))
        .collect();
    assert_eq!(served, [(SITE, true), ("other.example.com", false)]);
    assert_eq!((a.visitors.since_start, a.visitors.post_quantum), (1, 1));
    assert_eq!((g.agents[0].key, g.agents[0].runs), (lab.agent_id, 1));
    for link in a.links.iter().chain(&g.agents[0].links) {
        assert!(link.post_quantum, "{link:?}");
        // Not always over loopback: the two can also find each other's address in the local network.
        let way = link.way.as_deref();
        assert!(
            way.is_none_or(|way| way.starts_with("direct, ")),
            "{link:?}"
        );
    }

    gateway.shutdown().await;
    agent.until(Status::Waiting).await;
    let Report::Agent(a) = ask(&lab, "agent.key").await.unwrap() else {
        panic!("not an agent");
    };
    assert_ne!(a.health.state, Status::Connected);
    assert!(a.health.problem.is_some());
    assert!(!a.sites[0].served);
    agent.stop().await;
    assert!(ask(&lab, "agent.key").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_says_that_udp_may_be_blocked() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    gateway.shutdown().await;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = silent.local_addr().unwrap().to_string();
    config.gateway.addresses = vec![address.clone()];
    config.transport.idle_timeout_ms = 300;
    let mut agent = lab.run_agent(config);
    agent.until(Status::Waiting).await;
    let Report::Agent(report) = ask(&lab, "agent.key").await.unwrap() else {
        panic!("not an agent");
    };
    let problem = report.health.problem.unwrap();
    let expected = format!("cannot reach the gateway: no answer over UDP from {address}. Either");
    assert!(problem.starts_with(&expected), "{problem}");
    agent.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_server_that_takes_no_connections_is_in_the_status() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    // Two are not there. One closes each connection at once, and one does when it has read the request, as
    // many web servers do with a request that they do not like.
    // Ports that the system gives to nobody. One that was free a moment ago can belong to another test now.
    let gone = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let closes = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reads = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closes_at = closes.local_addr().unwrap();
    let reads_at = reads.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            drop(closes.accept().await);
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = reads.accept().await.unwrap();
            tokio::spawn(async move { stream.read(&mut [0; 1024]).await });
        }
    });
    let mut config = lab.agent_config(&gateway);
    for (path, origin) in [
        ("/get", gone[0]),
        ("/post", gone[1]),
        ("/closes", closes_at),
        ("/reads", reads_at),
    ] {
        config.sites[0].rules.push(IngressConfig {
            path: path.into(),
            origin: format!("http://{origin}"),
        });
    }
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let down = async || {
        let Report::Agent(report) = ask(&lab, "agent.key").await.unwrap() else {
            panic!("not an agent");
        };
        let down = report.sites[0].origins_down.clone();
        let origins = down.into_iter().map(|down| down.origin);
        origins.collect::<HashSet<_>>()
    };
    let visit = async |path: &str| {
        let visit = lab.visit(gateway.visitor_address(), SITE, get(path));
        visit.await.unwrap().0
    };
    assert_eq!(visit("/public").await, StatusCode::OK);
    assert_eq!(visit("/unknown").await, StatusCode::NOT_FOUND);
    assert_eq!(visit("/reads").await, StatusCode::BAD_GATEWAY);
    assert_eq!(visit("/get").await, StatusCode::BAD_GATEWAY);
    for path in ["/post", "/closes", "/reads"] {
        let upload = format!("POST {path} HTTP/1.1\r\nhost: {SITE}\r\ncontent-length: 1\r\n\r\nx");
        let answer = raw(&lab, gateway.visitor_address(), &upload).await;
        assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    }
    let expected: HashSet<_> = [gone[0], gone[1], closes_at]
        .map(|at| at.to_string())
        .into();
    let told = async {
        while down().await != expected {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(PATIENCE, told).await.unwrap();
    // Longer than a look takes.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(down().await, expected);
}

/// Joins like the command does. The certificate is ours, so no authority is asked.
async fn joined(lab: &Lab, code: &str, name: &str) -> anyhow::Result<EvapodConfig> {
    let (folder, ca) = (lab.path(name), lab.path("ca.pem"));
    let origin = format!("http://{}", lab.origin);
    join::set_up(code, &origin, &folder, Some(&ca)).await?;
    Ok(config_in(lab, name))
}

fn config_in(lab: &Lab, folder: &str) -> EvapodConfig {
    let file = lab.path(folder).join("agent.toml");
    let config: AgentConfig = evapod_core::config::load(&file).unwrap();
    let ConnectorConfig::Evapod(mut config) = config.connector else {
        panic!("the wrong connector");
    };
    config.sites[0].certificate = CertificateConfig::Files(lab.certificate(SITE));
    config
}

/// Nobody is in the configuration, and agents can join.
fn join_config(lab: &Lab) -> GatewayConfig {
    let mut config = lab.gateway_config();
    config.agents.clear();
    config.join = Some(JoinConfig {
        state_dir: lab.path("state"),
        addresses: vec![],
        share_domain: None,
    });
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn port_80_only_sends_visitors_to_https() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.redirect_listen = Some("127.0.0.1:0".parse().unwrap());
    // Without an agent: the name is ours all the same.
    let gateway = Gateway::start(config).await.unwrap();
    let ask = async |request: String| {
        let address = gateway.redirect_address().unwrap();
        let mut visitor = TcpStream::connect(address).await.unwrap();
        visitor.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        let end = visitor.read_to_string(&mut answer);
        timeout(PATIENCE, end).await.unwrap().unwrap();
        answer
    };
    let answer = ask(format!("GET /a?b=c HTTP/1.1\r\nhost: {SITE}\r\n\r\n")).await;
    assert!(answer.starts_with("HTTP/1.1 308 "), "{answer}");
    let location = format!("location: https://{SITE}/a?b=c\r\n");
    assert!(answer.contains(&location), "{answer}");
    let answer = ask("GET / HTTP/1.1\r\nhost: other.example.com\r\n\r\n".into()).await;
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    // Who says nothing is let go.
    assert_eq!(ask(String::new()).await, "");
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn names_to_share_are_new_and_below_the_domain() {
    let lab = Lab::new().await;
    let mut config = join_config(&lab);
    let error = join::invite_to_share(&config).err().unwrap();
    assert!(error.to_string().contains("share_domain"), "{error}");
    let domain = |config: &mut GatewayConfig, name: &str| {
        config.join.as_mut().unwrap().share_domain = Some(name.into());
    };
    for wrong in ["", ".example.com", "a b.example.com", "UPPER.example.com"] {
        domain(&mut config, wrong);
        assert!(join::invite_to_share(&config).is_err(), "{wrong:?}");
    }
    domain(&mut config, "share.example.com");
    let names = [(); 2].map(|()| join::invite_to_share(&config).unwrap().hostnames().to_vec());
    assert_ne!(names[0], names[1]);
    for name in names.iter().flatten() {
        let label = name.strip_suffix(".share.example.com").unwrap();
        assert_eq!(label.len(), 15, "{name}");
        assert!(label.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_joins_with_a_code_that_works_once() {
    let lab = Lab::new().await;
    let mut config = join_config(&lab);
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let addresses = gateway.quic_addresses();
    let addresses = addresses.iter().map(ToString::to_string).collect();
    config.join.as_mut().unwrap().addresses = addresses;

    let code = join::invite(&config, vec![SITE.into()])
        .unwrap()
        .to_string();
    let error = joined(&lab, &code[..code.len() - 9], "a").await;
    assert!(error.unwrap_err().to_string().contains("complete code"));
    let agent_config = joined(&lab, &code, "a").await.unwrap();
    let mut agent = lab.run_agent(agent_config);
    agent.until(Status::Connected).await;
    let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
    assert_eq!(visit.await.unwrap().0, StatusCode::OK);

    let error = joined(&lab, &code, "b").await.unwrap_err();
    assert!(error.to_string().contains("works once"), "{error:#}");
    assert!(!lab.path("b").exists(), "nothing stays of a failed try");
    let error = join::invite(&config, vec![SITE.into()]).err().unwrap();
    assert!(format!("{error:#}").contains("two keys"), "{error:#}");

    // Rights that were given with a code survive a new list in the configuration, and a restart.
    gateway.allow(&[]).await.unwrap();
    assert_eq!(gateway.served(), [SITE]);
    agent.stop().await;
    gateway.shutdown().await;
    let gateway = Gateway::start(join_config(&lab)).await.unwrap();
    let mut agent_config = lab.agent_config(&gateway);
    agent_config.secret_key_file = lab.path("a/agent.key");
    let mut agent = lab.run_agent(agent_config);
    agent.until(Status::Connected).await;

    // The command changes only files. The gateway has to notice.
    let state = State::open(&lab.path("state")).unwrap();
    assert_eq!(state.revoke(SITE).unwrap().len(), 1);
    let result = timeout(PATIENCE, agent.task).await.unwrap().unwrap();
    assert!(result.unwrap_err().to_string().contains("does not allow"));
    gateway.shutdown().await;
}

/// Holds what the gateway needs before it can write down a right, like a disk that does not answer.
fn slow_disk(lab: &Lab) -> fs::File {
    let disk = fs::File::create(lab.path("state/lock")).unwrap();
    disk.lock().unwrap();
    disk
}

/// With two threads, so that it shows when one of them waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disk_that_does_not_answer_stops_nobody_but_the_agent_that_joins() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.join = join_config(&lab).join;
    config.transport.keep_alive_ms = 300;
    config.transport.idle_timeout_ms = 2_000;
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let addresses = gateway.quic_addresses();
    let addresses = addresses.iter().map(ToString::to_string).collect();
    config.join.as_mut().unwrap().addresses = addresses;
    let code = join::invite(&config, vec![OTHER.into()]).unwrap();
    let code = code.to_string();

    let disk = slow_disk(&lab);
    let visits = async {
        // Twice as long as a connection lives without a word.
        let began = std::time::Instant::now();
        while began.elapsed() < Duration::from_secs(4) {
            let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
            let answer = timeout(PATIENCE, visit)
                .await
                .expect("the gateway stands still");
            assert_eq!(answer.unwrap().0, StatusCode::OK);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(disk);
    };
    let (joined, ()) = tokio::join!(joined(&lab, &code, "a"), visits);
    joined.expect("the disk answered in the end");
    agent.stop().await;
    gateway.shutdown().await;
}

/// It starts while the gateway is still writing down its right, and meanwhile the owner takes another one away.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_joined_without_hearing_it_can_go_on() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.join = join_config(&lab).join;
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let addresses = gateway.quic_addresses();
    let addresses = addresses.iter().map(ToString::to_string).collect();
    config.join.as_mut().unwrap().addresses = addresses;
    let code = join::invite(&config, vec![OTHER.into()]).unwrap();

    let disk = slow_disk(&lab);
    let error = joined(&lab, &code.to_string(), "a").await.unwrap_err();
    assert!(
        error.to_string().contains("Go on as if it had worked"),
        "{error:#}"
    );
    // So the program does not end before it is done.
    assert!(!files::wait_for_writes(Duration::ZERO));
    let mut agent = lab.run_agent(config_in(&lab, "a"));
    let answers = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(disk);
    };
    let (allowed, ()) = tokio::join!(gateway.allow(&[]), answers);
    allowed.unwrap();
    agent.until(Status::Connected).await;
    assert_eq!(gateway.served(), [OTHER]);
    let mut other = lab.run_agent(lab.agent_config(&gateway));
    let ended = timeout(PATIENCE, &mut other.task).await.unwrap().unwrap();
    assert!(ended.unwrap_err().to_string().contains("does not allow"));
    agent.stop().await;
    gateway.shutdown().await;
}

/// The gateway looks at the files once a second, and here they are the same before and after.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_revoked_right_after_it_joined_is_cut_off() {
    let lab = Lab::new().await;
    let mut config = join_config(&lab);
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let addresses = gateway.quic_addresses();
    let addresses = addresses.iter().map(ToString::to_string).collect();
    config.join.as_mut().unwrap().addresses = addresses;
    let code = join::invite(&config, vec![SITE.into()]).unwrap();
    let agent_config = joined(&lab, &code.to_string(), "a").await.unwrap();
    let state = State::open(&lab.path("state")).unwrap();
    assert_eq!(state.revoke(SITE).unwrap().len(), 1);
    let agent = lab.run_agent(agent_config);
    let result = timeout(PATIENCE, agent.task).await;
    let error = result.unwrap().unwrap().unwrap_err();
    assert!(error.to_string().contains("does not allow"));
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_codes_for_a_name_let_one_agent_in() {
    let lab = Lab::new().await;
    let mut config = join_config(&lab);
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let addresses = gateway.quic_addresses();
    let addresses = addresses.iter().map(ToString::to_string).collect();
    config.join.as_mut().unwrap().addresses = addresses;
    let code = || {
        join::invite(&config, vec![SITE.into()])
            .unwrap()
            .to_string()
    };
    let (first, second) = (code(), code());
    let both = tokio::join!(joined(&lab, &first, "a"), joined(&lab, &second, "b"));
    assert!(both.0.is_ok() != both.1.is_ok(), "{both:?}");
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_works_over_the_relay() {
    let lab = Lab::new().await;
    let mut config = join_config(&lab);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    config.listen.set_port(port);
    config.relay = Some(GatewayRelayConfig {
        url: format!("https://localhost:{port}").parse().unwrap(),
        certificate: CertificateConfig::Files(lab.certificate("localhost")),
        ca_file: Some(lab.path("ca.pem")),
    });
    let gateway = Gateway::start(config.clone()).await.unwrap();
    let code = join::invite(&config, vec![SITE.into()]).unwrap();
    let agent_config = joined(&lab, &code.to_string(), "a").await.unwrap();
    let mut agent = lab.run_agent(agent_config);
    agent.until(Status::Connected).await;
    let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
    assert_eq!(visit.await.unwrap().0, StatusCode::OK);
    agent.stop().await;
    gateway.shutdown().await;
}

/// Two visitors, on whatever connections they get, share 5 MB/s. How long it takes at most says more
/// about the machine than about the limit: a busy one needs seconds without any. That the limit does
/// not slow visitors down too much is tested next to it, in `bandwidth.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn visitors_share_the_bandwidth_of_an_agent() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    config.bandwidth.to_visitors_mbit = NonZeroU32::new(40);
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let load = || async {
        let mut tls = lab
            .handshake(gateway.visitor_address(), SITE)
            .await
            .unwrap();
        let request = format!("GET /public/large HTTP/1.1\r\nHost: {SITE}\r\n\r\n");
        tls.write_all(request.as_bytes()).await.unwrap();
        tls.read_exact(&mut vec![0; 3 << 20]).await.unwrap();
    };
    let start = std::time::Instant::now();
    let both = async { tokio::join!(load(), load()) };
    timeout(PATIENCE, both).await.unwrap();
    let took = start.elapsed().as_secs_f64();
    assert!(took > 1.1, "6 MB took {took} s");
    agent.stop().await;
    gateway.shutdown().await;
}

/// Returns when the gateway has this many visitors.
async fn visitors_left(lab: &Lab, wanted: usize) {
    let left = async {
        while !matches!(ask(lab, "gateway.key").await, Ok(Report::Gateway(g)) if g.visitors == wanted)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let left = timeout(PATIENCE, left).await;
    left.unwrap_or_else(|_| panic!("there are never {wanted} visitors"));
}

/// What nobody reads waits in memory that all of the system's connections share. On GitHub's Macs all of them stood still
/// for seconds, also those of another program, just when it was nearly full and the system got more. Every test at that
/// time fails then. So visitors and web servers here leave less of it than usual.
fn small_socket() -> std::io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(64 << 10)?;
    socket.set_send_buffer_size(64 << 10)?;
    Ok(socket)
}

/// For visitors that did not read when they were cut off. When both sides are on one Mac, about one in five never
/// hears of it, also with plain sockets and without evapod. On Linux everybody does. Whoever says something
/// afterwards hears it.
async fn says_something(visitor: &mut (impl AsyncWrite + Unpin)) {
    // An error is the news already.
    let _ = visitor.write_all(b"\r\n").await;
    let _ = visitor.flush().await;
}

/// Reads until the end or an error, and counts. Only standing still takes too long: a slow machine needs more
/// than a minute for [`LARGE`].
async fn read_on(visitor: &mut (impl AsyncRead + Unpin)) -> (usize, std::io::Result<()>) {
    let (mut received, mut buffer) = (0, vec![0; 64 << 10]);
    loop {
        let read = timeout(PATIENCE, visitor.read(&mut buffer)).await;
        match read.expect("nothing moves") {
            Ok(0) => return (received, Ok(())),
            Ok(length) => received += length,
            Err(error) => return (received, Err(error)),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_stops_reading_is_cut_off() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.limits.stall_timeout_ms = 300;
    let gateway = Gateway::start(config).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;

    let mut visitor = lab
        .handshake(gateway.visitor_address(), SITE)
        .await
        .unwrap();
    let request = format!("GET /public/large HTTP/1.1\r\nhost: {SITE}\r\n\r\n");
    visitor.write_all(request.as_bytes()).await.unwrap();
    // Reading before that would save it.
    visitors_left(&lab, 0).await;
    says_something(&mut visitor).await;
    let (received, end) = read_on(&mut visitor).await;
    assert!(end.is_err(), "a cut must not look like a normal end");
    assert!(received < LARGE, "{received} bytes");

    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_of_two_visitors_that_wait_makes_room() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    // Room for one visitor that waits.
    config.limits.waiting_bytes = Some(1);
    let gateway = Gateway::start(config).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;

    let request =
        format!("GET /public/large HTTP/1.1\r\nhost: {SITE}\r\nconnection: close\r\n\r\n");
    let mut visitors = Vec::new();
    for _ in 0..2 {
        let handshake = lab.handshake(gateway.visitor_address(), SITE);
        let mut visitor = handshake.await.unwrap();
        visitor.write_all(request.as_bytes()).await.unwrap();
        visitors.push(visitor);
    }
    // Reading before that would save both. Which one began to wait first is up to the machine. That the
    // longest waiting one goes is tested in `limits.rs`, without a clock.
    visitors_left(&lab, 1).await;
    let mut stayed = 0;
    for visitor in &mut visitors {
        says_something(visitor).await;
        let (received, end) = read_on(visitor).await;
        assert_eq!(end.is_ok(), received > LARGE, "{received} bytes, {end:?}");
        stayed += usize::from(end.is_ok());
    }
    assert_eq!(stayed, 1);

    agent.stop().await;
    gateway.shutdown().await;
}

/// How a visitor sends more than the origin takes.
#[derive(Debug, Clone, Copy)]
enum Flood {
    Http1,
    Http2,
    WebSocket,
}

/// An upload that is sent until it is cut off.
struct Upload {
    task: JoinHandle<()>,
    sent: Arc<AtomicUsize>,
}

impl Upload {
    /// Returns when nothing of it has moved for a while.
    async fn waits(&self) {
        let mut before = 0;
        timeout(PATIENCE, async {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let sent = self.sent.load(Ordering::Relaxed);
                if sent > 0 && sent == before {
                    return;
                }
                before = sent;
            }
        })
        .await
        .expect("somebody still takes it");
    }
}

/// A body of [`LARGE`] zeros that says how much of it has been asked for.
struct Zeros(Arc<AtomicUsize>);

const PIECE: &[u8] = &[0; 64 << 10];

impl Body for Zeros {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let is_done = self.0.fetch_add(PIECE.len(), Ordering::Relaxed) >= LARGE;
        Poll::Ready((!is_done).then(|| Ok(Frame::data(Bytes::from_static(PIECE)))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact((LARGE - self.0.load(Ordering::Relaxed).min(LARGE)) as u64)
    }
}

async fn flood(lab: &Lab, gateway: SocketAddr, how: Flood) -> Upload {
    let sent = Arc::new(AtomicUsize::new(0));
    if let Flood::Http2 = how {
        let tls = lab.handshake_for(gateway, SITE, "h2").await.unwrap();
        let handshake =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls));
        let (mut sender, connection) = handshake.await.unwrap();
        let request = Request::post(format!("https://{SITE}/public/stuck"));
        let body = Zeros(sent.clone());
        let task = tokio::spawn(async move {
            let request = sender.send_request(request.body(body).unwrap());
            let (request, _) = tokio::join!(request, connection);
            assert!(request.is_err());
        });
        return Upload { task, sent };
    }
    let head = match how {
        Flood::WebSocket => {
            "GET /public/stuck HTTP/1.1\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
             sec-websocket-version: 13\r\nsec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
        }
        _ => "POST /public/stuck HTTP/1.1\r\ncontent-length: 67108864\r\n",
    };
    let mut tls = lab.handshake(gateway, SITE).await.unwrap();
    let head = format!("{head}host: {SITE}\r\n\r\n");
    tls.write_all(head.as_bytes()).await.unwrap();
    if let Flood::WebSocket = how {
        let mut answer = [0; 1024];
        let length = tls.read(&mut answer).await.unwrap();
        assert!(answer[..length].starts_with(b"HTTP/1.1 101"));
    }
    let counted = sent.clone();
    let task = tokio::spawn(async move {
        while tls.write_all(PIECE).await.is_ok() {
            let sent = counted.fetch_add(PIECE.len(), Ordering::Relaxed);
            assert!(sent < LARGE, "it was not cut off");
        }
    });
    Upload { task, sent }
}

/// Returns the one that stays. Usually the first one goes, but on a busy machine it can begin to wait after the
/// second. That the longest waiting one goes is tested in `limits.rs`, without a clock.
async fn one_has_to_go(mut first: Upload, mut second: Upload, how: Flood) -> JoinHandle<()> {
    let gone = async {
        tokio::select! {
            gone = &mut first.task => (gone, second.task),
            gone = &mut second.task => (gone, first.task),
        }
    };
    let gone = timeout(PATIENCE, gone).await;
    let (gone, stays) = gone.unwrap_or_else(|_| panic!("{how:?}: one had to go"));
    gone.unwrap();
    assert!(!stays.is_finished(), "{how:?}: the other one may stay");
    stays
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_wait_for_a_slow_origin_make_room_for_the_next() {
    for how in [Flood::Http1, Flood::Http2, Flood::WebSocket] {
        let lab = Lab::new().await;
        let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
        let mut config = lab.agent_config(&gateway);
        // Room for one visitor that waits.
        config.waiting_bytes = Some(1);
        let mut agent = lab.run_agent(config);
        agent.until(Status::Connected).await;
        let address = gateway.visitor_address();

        let first = flood(&lab, address, how).await;
        first.waits().await;
        assert!(!first.task.is_finished(), "{how:?}: there was room for it");
        let second = flood(&lab, address, how).await;
        let stays = one_has_to_go(first, second, how).await;

        let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        stays.abort();
        agent.stop().await;
        gateway.shutdown().await;
    }
}

/// They cost the gateway's program nothing, but they fill the buffers that the kernel has for it.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_nobody_takes_make_room_in_the_gateway_too() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    // Room for one visitor that waits.
    config.limits.waiting_bytes = Some(1);
    let gateway = Gateway::start(config).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    let first = flood(&lab, address, Flood::Http1).await;
    first.waits().await;
    assert!(!first.task.is_finished(), "there was room for it");
    let second = flood(&lab, address, Flood::Http1).await;
    one_has_to_go(first, second, Flood::Http1).await.abort();
    agent.stop().await;
    gateway.shutdown().await;
}

/// One HTTP/2 visitor can make the agent open many connections to the origin.
#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_reads_none_of_many_answers_is_cut_off() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    // The least there can be. It is enough for a few answers.
    config.waiting_bytes = Some(1);
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    let tls = lab.handshake_for(address, SITE, "h2").await.unwrap();
    let handshake = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls));
    let (sender, connection) = handshake.await.unwrap();
    let connection = tokio::spawn(connection);
    let mut answers = Vec::new();
    for _ in 0..50 {
        let request = Request::get(format!("https://{SITE}/public/large"));
        let request = request.body(Full::<Bytes>::default()).unwrap();
        // The later ones may already fail.
        answers.push(sender.clone().send_request(request).await);
    }
    let cut = timeout(PATIENCE, connection).await;
    cut.expect("it has far more than the room").unwrap().ok();
    let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    agent.stop().await;
    gateway.shutdown().await;
}

/// The answers of evapod itself take no place among the requests under way.
#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_takes_no_refusals_is_cut_off() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    for (window, stays) in [(0, false), (65_535, true)] {
        let tls = lab.handshake_for(address, SITE, "h2").await.unwrap();
        let handshake = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(window)
            .handshake(TokioIo::new(tls));
        let (sender, connection) = handshake.await.unwrap();
        let mut connection = tokio::spawn(connection);
        let mut answers = Vec::new();
        for _ in 0..100 {
            let request = Request::get(format!("https://{SITE}/private"));
            let request = request.body(Full::<Bytes>::default()).unwrap();
            // The later ones may already fail.
            answers.push(sender.clone().send_request(request).await);
        }
        match stays {
            true => {
                for answer in answers {
                    let answer = answer.unwrap();
                    assert_eq!(answer.status(), StatusCode::NOT_FOUND);
                    answer.into_body().collect().await.unwrap();
                }
                assert!(!connection.is_finished());
            }
            false => {
                let cut = timeout(PATIENCE, &mut connection).await;
                cut.expect("it takes none of 100 answers").unwrap().ok();
            }
        }
    }
    agent.stop().await;
    gateway.shutdown().await;
}

/// The origin reads nothing, so a connection to it would otherwise stay for good, with its data.
#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_leaves_takes_its_upload_with_it() {
    for how in [Flood::Http2, Flood::Http1] {
        let mut lab = Lab::new().await;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        lab.origin = origin.local_addr().unwrap();
        let mut config = lab.gateway_config();
        config.limits.stall_timeout_ms = 2000;
        let gateway = Gateway::start(config).await.unwrap();
        let mut agent = lab.run_agent(lab.agent_config(&gateway));
        agent.until(Status::Connected).await;

        let visitor = flood(&lab, gateway.visitor_address(), how).await;
        let (mut upload, _) = timeout(PATIENCE, origin.accept()).await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Harmless while the agent is there, and an error once it has closed the connection.
        let mut still_there = async || upload.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
        still_there().await.unwrap();
        visitor.task.abort();
        let gone = timeout(Duration::from_secs(10), async {
            while still_there().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        assert!(gone.await.is_ok(), "{how:?}: the connection is still open");
        agent.stop().await;
        gateway.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_cannot_open_connections_without_end() {
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.limits.new_visitors_burst = NonZeroU32::new(3).unwrap();
    config.limits.new_visitors_per_second = NonZeroU32::MIN;
    let gateway = Gateway::start(config).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let mut answered = 0;
    for number in 1..=10 {
        let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
        let good = visit.await.is_ok();
        assert!(good || number > 3, "visit {number}");
        answered += usize::from(good);
    }
    assert!(answered < 10);
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_run_takes_the_places_of_an_older_one_and_keeps_them() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let all = wire::MAX_CONNECTIONS;
    let start = async || {
        let mut config = lab.agent_config(&gateway);
        config.connections = Connections::try_from(all).unwrap();
        let mut agent = lab.run_agent(config);
        agent.until(Status::Connected).await;
        agent
    };
    let mut older = start().await;
    timeout(PATIENCE, async {
        while gateway.connections(SITE) < usize::from(all) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let newer = start().await;
    older.until(Status::Waiting).await;
    // It tries again and again meanwhile.
    let back = older.status.wait_for(|status| *status == Status::Connected);
    assert!(timeout(Duration::from_secs(1), back).await.is_err());
    assert_eq!(gateway.connections(SITE), usize::from(all));

    newer.stop().await;
    older.until(Status::Connected).await;
    older.stop().await;
    gateway.shutdown().await;
}

/// Each request under way has a connection to the origin, and those are files for the agent. Without a
/// limit, one visitor could use up all that it may open.
#[tokio::test(flavor = "multi_thread")]
async fn an_address_cannot_have_requests_under_way_without_end() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();

    let tls = lab.handshake_for(address, SITE, "h2").await.unwrap();
    // On a runtime of its own, so that it can vanish without a word.
    let visitor = tokio::runtime::Runtime::new().unwrap();
    visitor.spawn(async {
        let handshake =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls));
        let (sender, connection) = handshake.await.unwrap();
        for _ in 0..256 {
            let mut sender = sender.clone();
            tokio::spawn(async move {
                // Again if somebody else had the place just then. One that has it gets no answer.
                loop {
                    let request = Request::get(format!("https://{SITE}/public/stuck"));
                    let request = request.body(Full::<Bytes>::default()).unwrap();
                    sender.send_request(request).await.unwrap();
                }
            });
        }
        connection.await
    });
    let refused = async {
        let no_place = StatusCode::SERVICE_UNAVAILABLE;
        while lab.visit(address, SITE, get("/public")).await.unwrap().0 != no_place {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let refused = timeout(PATIENCE, refused).await;
    refused.expect("there is no end to the places");

    visitor.shutdown_background();
    let again = async {
        while lab.visit(address, SITE, get("/public")).await.unwrap().0 != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    timeout(PATIENCE, again).await.expect("the places are free");
    agent.stop().await;
    gateway.shutdown().await;
}

/// Sends these bytes and returns everything that comes back within a second.
async fn raw(lab: &Lab, gateway: SocketAddr, request: &str) -> String {
    let mut tls = lab.handshake(gateway, SITE).await.unwrap();
    // It may be refused before all of it has been sent.
    let _ = tls.write_all(request.as_bytes()).await;
    let mut answer = Vec::new();
    let _ = timeout(Duration::from_secs(1), tls.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn strange_requests_do_not_confuse_the_origin() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();
    let host = format!("host: {SITE}\r\n");

    // The rules look at the path, and an origin does not see it in this one.
    let request = format!("CONNECT /public HTTP/1.1\r\n{host}\r\n");
    let answer = raw(&lab, address, &request).await;
    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");

    let request = format!(
        "GET /public HTTP/1.1\r\n{host}x: {}\r\n\r\n",
        "x".repeat(200_000)
    );
    let answer = raw(&lab, address, &request).await;
    assert!(!answer.contains("path: /public"), "it reached the origin");

    // Where a body ends is told once, and it is true.
    for (headers, body, wanted) in [
        (
            "content-length: 5\r\ntransfer-encoding: chunked\r\n",
            "3\r\nabc\r\n0\r\n\r\n",
            "transfer-encoding: chunked\n",
        ),
        (
            "content-length: 3\r\nconnection: content-length\r\n",
            "abc",
            "content-length: 3\n",
        ),
        ("content-length: 0\r\n", "", "content-length: 0\n"),
    ] {
        let request = format!("POST /public HTTP/1.1\r\n{host}{headers}\r\n{body}");
        let answer = raw(&lab, address, &request).await;
        let (_, seen) = answer.split_once("path: /public\n").expect("an answer");
        let told = seen.matches("content-length").count() + seen.matches("transfer-enc").count();
        assert!(told == 1 && seen.contains(wanted), "{headers}: {seen}");
    }
    agent.stop().await;
    gateway.shutdown().await;
}

/// A UDP line that takes `delay` in each direction and loses every packet number `loses` on the way to `to`.
/// The agent soon finds the gateway's own address too, and then uses that one.
async fn bad_line(to: SocketAddr, delay: Duration, loses: usize) -> SocketAddr {
    bad_line_until(CancellationToken::new(), to, delay, loses).await
}

/// After `cut` nothing gets through any more, in no direction.
async fn bad_line_until(
    cut: CancellationToken,
    to: SocketAddr,
    delay: Duration,
    loses: usize,
) -> SocketAddr {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = front.local_addr().unwrap();
    /// Passes on to `peer` what `from` receives, in order.
    fn pass(
        from: Arc<UdpSocket>,
        to: Arc<UdpSocket>,
        peer: SocketAddr,
        delay: Duration,
    ) -> JoinHandle<()> {
        let (sender, mut waiting) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok(length) = from.recv(&mut buffer).await {
                let _ = sender.send((tokio::time::Instant::now(), buffer[..length].to_vec()));
            }
        });
        tokio::spawn(async move {
            while let Some((arrived, packet)) = waiting.recv().await {
                tokio::time::sleep_until(arrived + delay).await;
                let _ = to.send_to(&packet, peer).await;
            }
        })
    }
    let line = front.clone();
    tokio::spawn(async move {
        let mut backs = std::collections::HashMap::new();
        let (mut buffer, mut count) = (vec![0; 65_536], 0_usize);
        while let Ok((length, peer)) = line.recv_from(&mut buffer).await {
            count += 1;
            if count.is_multiple_of(loses) || cut.is_cancelled() {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(free) = backs.entry(peer) {
                let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let back_again = pass(back.clone(), line.clone(), peer, delay);
                let cut = cut.clone();
                tokio::spawn(async move {
                    cut.cancelled().await;
                    back_again.abort();
                });
                free.insert(back);
            }
            let (back, packet) = (backs[&peer].clone(), buffer[..length].to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = back.send_to(&packet, to).await;
            });
        }
    });
    address
}

/// An origin that says who it belongs to.
async fn origin_that_says(text: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |_| async move {
                Ok::<_, Infallible>(http::Response::new(Full::<Bytes>::from(text)))
            });
            let server = hyper::server::conn::http1::Builder::new();
            tokio::spawn(server.serve_connection(TokioIo::new(stream), service));
        }
    });
    address
}

type H2 = hyper::client::conn::http2::SendRequest<Empty<Bytes>>;

/// An HTTP/2 visitor that has room for `window` bytes. The task ends with its connection.
async fn h2(lab: &Lab, gateway: SocketAddr, window: u32) -> (H2, JoinHandle<hyper::Result<()>>) {
    let tls = lab.handshake_for(gateway, SITE, "h2").await.unwrap();
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(window)
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    (sender, tokio::spawn(connection))
}

async fn h2_get(sender: &mut H2, path: &str) -> http::Response<Incoming> {
    let request = Request::get(format!("https://{SITE}{path}"));
    let request = request.body(Empty::new()).unwrap();
    let answer = timeout(PATIENCE, sender.send_request(request)).await;
    answer.expect("no answer").unwrap()
}

/// Sends a request over HTTP/1.1 and reads the start of the answer.
async fn begin(lab: &Lab, gateway: SocketAddr, request: &str) -> (TlsStream<TcpStream>, Vec<u8>) {
    let mut tls = lab.handshake(gateway, SITE).await.unwrap();
    let head = format!("{request}host: {SITE}\r\n\r\n");
    tls.write_all(head.as_bytes()).await.unwrap();
    let mut start = vec![0; 1024];
    let length = timeout(PATIENCE, tls.read(&mut start)).await.unwrap();
    start.truncate(length.unwrap());
    (tls, start)
}

/// What the gateway says about the only key.
async fn runs(lab: &Lab) -> (usize, usize) {
    match ask(lab, "gateway.key").await.unwrap() {
        Report::Gateway(report) => (report.agents[0].runs, report.agents[0].leaving_runs),
        other => panic!("{other:?}"),
    }
}

/// One of them is enough for [`Status::Connected`]. An agent that is stopped while it still makes others takes up to 3
/// seconds longer to end.
async fn until_all_are_connected(gateway: &Gateway, config: &EvapodConfig) {
    let all = usize::from(config.connections.get());
    let connected = async {
        while gateway.connections(SITE) != all {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, connected).await.unwrap();
}

async fn until_an_agent_leaves(lab: &Lab) {
    let leaves = async {
        while runs(lab).await.1 == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(PATIENCE, leaves).await.unwrap();
}

/// The promise of section 14 of RFC 0001.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_finishes_everything_while_another_takes_the_new_visitors() {
    const DOWNLOAD: usize = 20 << 20;
    const UPLOAD: usize = 4 << 20;
    // The agent gets it in one piece, and the visitor has less room. So all of it is taken long before it is written.
    const SLOW: usize = 5_000;
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let address = gateway.visitor_address();
    let config = |origin: SocketAddr, name: &str| {
        let mut config = lab.agent_config(&gateway);
        config.sites[0].rules[0].origin = format!("http://{origin}");
        config.status_socket = Some(lab.path(name));
        config
    };
    let standby = origin_that_says("the other agent").await;
    let mut other = lab.run_agent(config(standby, "other.sock"));
    other.until(Status::Connected).await;
    let mut agent = lab.run_agent(config(lab.origin, "agent.sock"));
    agent.until(Status::Connected).await;
    assert_eq!(runs(&lab).await, (2, 0));

    // It asks as if for events, but the answer is none.
    let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\naccept: text/event-stream\r\n");
    let (mut download, start) = begin(&lab, address, &request).await;
    let mut upload = lab.handshake(address, SITE).await.unwrap();
    let request =
        format!("POST /public/count HTTP/1.1\r\nhost: {SITE}\r\ncontent-length: {UPLOAD}\r\n\r\n");
    upload.write_all(request.as_bytes()).await.unwrap();
    upload.write_all(&vec![0; UPLOAD / 2]).await.unwrap();
    let (mut slow, slow_connection) = h2(&lab, address, 1_000).await;
    let mut slow = h2_get(&mut slow, &format!("/public/sized/{SLOW}")).await;
    let (_idle, idle_connection) = {
        let (mut idle, connection) = h2(&lab, address, 1 << 20).await;
        assert_eq!(h2_get(&mut idle, "/public").await.status(), StatusCode::OK);
        (idle, connection)
    };

    agent.stop.gently();
    // From the first moment on nobody gets an error, whichever agent answers.
    let start_of_leaving = std::time::Instant::now();
    while runs(&lab).await != (1, 1) {
        let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(start_of_leaving.elapsed() < PATIENCE);
    }
    for _ in 0..5 {
        let (status, text) = lab.visit(address, SITE, get("/public")).await.unwrap();
        assert_eq!((status, &*text), (StatusCode::OK, "the other agent"));
    }

    let ended = tokio::spawn(agent.ended());
    let download = async {
        let (received, end) = read_on(&mut download).await;
        end.unwrap();
        let head = start.windows(4).position(|four| four == b"\r\n\r\n");
        assert_eq!(received + start.len() - head.unwrap() - 4, DOWNLOAD);
    };
    let upload = async {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            upload.write_all(&vec![0; UPLOAD / 16]).await.unwrap();
        }
        // Without it the last bytes can stay in the visitor's TLS, when the socket was full.
        upload.flush().await.unwrap();
        let mut answer = String::new();
        upload.read_to_string(&mut answer).await.unwrap();
        assert!(answer.contains(&format!("received {UPLOAD}")), "{answer}");
        assert!(answer.contains("connection: close"), "{answer}");
    };
    let slow = async {
        // Longer than a goodbye may take.
        let mut received = 0;
        tokio::time::sleep(Duration::from_secs(7)).await;
        while let Some(frame) = slow.body_mut().frame().await {
            received += frame.unwrap().into_data().map_or(0, |data| data.len());
        }
        assert_eq!(received, SLOW);
        slow_connection.await.unwrap().unwrap();
    };
    let idle = async {
        let ended = timeout(Duration::from_secs(4), idle_connection).await;
        ended.expect("no goodbye").unwrap().unwrap();
    };
    let all = async { tokio::join!(download, upload, slow, idle) };
    timeout(PATIENCE, all).await.unwrap();
    let ended = timeout(Duration::from_secs(3), ended).await;
    ended.expect("nothing is under way any more").unwrap();
    // The goodbye of the agent is on its way to the gateway for a moment.
    let forgotten = async {
        while runs(&lab).await != (1, 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let forgotten = timeout(Duration::from_secs(3), forgotten).await;
    forgotten.expect("the gateway still counts the agent");

    other.stop().await;
    gateway.shutdown().await;
}

/// What the agent has written is still on its way for a while.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_waits_until_the_gateway_has_the_last_byte() {
    const ALL: usize = 8 << 20;
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let line = bad_line(gateway.quic_addresses()[0], Duration::from_millis(50), 50).await;
    let mut config = lab.agent_config(&gateway);
    config.gateway.addresses = vec![line.to_string()];
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let request = format!("GET /public/sized/{ALL} HTTP/1.1\r\n");
    let (mut download, start) = begin(&lab, gateway.visitor_address(), &request).await;

    agent.stop.gently();
    let ended = tokio::spawn(agent.ended());
    // Nothing else keeps the agent by then.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!ended.is_finished());
    let (received, end) = timeout(PATIENCE, read_on(&mut download)).await.unwrap();
    end.unwrap();
    assert!(received + start.len() > ALL, "{received} bytes");
    let ended = timeout(Duration::from_secs(3), ended).await;
    ended.expect("nothing is under way any more").unwrap();
    gateway.shutdown().await;
}

/// The visitor's line is slow, and the gateway has everything already. So the agent need not wait.
#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_passes_on_what_it_has_when_the_agent_is_gone() {
    const ALL: usize = 1 << 20;
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();
    // Without room in the kernel it waits in the gateway. With large packets, as inside one machine, the kernel would
    // give it room for everything. macOS takes no more than 512 here.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket2::SockRef::from(&socket).set_tcp_mss(500).unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let tcp = socket.connect(address).await.unwrap();
    let mut visitor = lab.handshake_over(tcp, SITE, "http/1.1").await.unwrap();
    let request = format!("GET /public/sized/{ALL} HTTP/1.1\r\nhost: {SITE}\r\n\r\n");
    visitor.write_all(request.as_bytes()).await.unwrap();
    visitor.read_exact(&mut [0; 16]).await.unwrap();

    agent.stop.gently();
    assert!(agent.ended().await < Duration::from_secs(5));
    // Nobody is there to take what a visitor sends now, and it must not cut the answer. With HTTP/2 it says all the
    // time how much more it has room for.
    let (mut received, mut buffer) = (16, vec![0; 16 << 10]);
    while received < ALL / 8 * 7 {
        visitor.write_all(request.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        received += visitor.read(&mut buffer).await.unwrap();
    }
    let (rest, end) = read_on(&mut visitor).await;
    end.unwrap();
    assert!(received + rest > ALL, "{} bytes", received + rest);
    gateway.shutdown().await;
}

/// Otherwise somebody's long download would take the site away for everybody.
#[tokio::test(flavor = "multi_thread")]
async fn the_only_agent_takes_visitors_while_it_leaves_and_ends_after_30_seconds() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();
    let (stuck, _) = begin(&lab, address, "GET /public/large HTTP/1.1\r\n").await;

    agent.stop.gently();
    let start = std::time::Instant::now();
    until_an_agent_leaves(&lab).await;
    let Report::Agent(report) = ask(&lab, "agent.key").await.unwrap() else {
        panic!("that is no agent");
    };
    assert_eq!(report.leaves_after, Some(1));
    let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (mut other, _connection) = h2(&lab, address, 1 << 20).await;
    let answer = h2_get(&mut other, "/public").await;
    assert_eq!(answer.status(), StatusCode::OK);
    // They came to nobody else, and would only come back. So these stay until the end.
    let (mut events, _) = begin(
        &lab,
        address,
        "GET /public/events HTTP/1.1\r\naccept: text/event-stream\r\n",
    )
    .await;
    let socket = "GET /public/stuck HTTP/1.1\r\nconnection: upgrade\r\nupgrade: websocket\r\n";
    let (mut socket, switched) = begin(&lab, address, socket).await;
    assert!(switched.starts_with(b"HTTP/1.1 101"));
    let mut rest = Vec::new();
    let end = async {
        tokio::select! {
            _ = events.read_to_end(&mut rest) => {}
            _ = socket.read_u8() => {}
        }
    };
    let end = timeout(Duration::from_secs(12), end).await;
    assert!(end.is_err(), "one of them was cut");

    agent.ended().await;
    let took = start.elapsed().as_secs_f64();
    assert!((29.0..35.0).contains(&took), "{took} s");
    drop((events, socket, other));
    // It still gets what the gateway has, and is cut off after that.
    let (mut reads, mut writes) = tokio::io::split(stuck);
    let speaks_after_the_cut = async {
        visitors_left(&lab, 0).await;
        says_something(&mut writes).await;
        std::future::pending::<Infallible>().await
    };
    let (received, end) = tokio::select! {
        read = read_on(&mut reads) => read,
        never = speaks_after_the_cut => match never {},
    };
    assert!(end.is_err(), "a cut must not look like a normal end");
    assert!(received < LARGE, "{received} bytes");
    gateway.shutdown().await;
}

/// They have no end to wait for, and browsers open them again.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_with_a_websocket_or_events_does_not_keep_an_agent() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut agent = lab.run_agent(lab.agent_config(&gateway));
    agent.until(Status::Connected).await;
    let address = gateway.visitor_address();
    let events = "GET /public/events HTTP/1.1\r\naccept: text/event-stream\r\n";
    let (mut events, _) = begin(&lab, address, events).await;
    let (mut h2, connection) = h2(&lab, address, 1 << 20).await;
    let request = Request::get(format!("https://{SITE}/public/events"));
    let request = request.header("accept", "text/event-stream");
    let h2_events = h2.send_request(request.body(Empty::new()).unwrap());
    let mut h2_events = h2_events.await.unwrap();
    let socket = "GET /public/stuck HTTP/1.1\r\nconnection: upgrade\r\nupgrade: websocket\r\n";
    let (mut socket, _) = begin(&lab, address, socket).await;
    // A browser opens connections that it may need.
    let _unused = lab.handshake(address, SITE).await.unwrap();

    agent.stop.gently();
    let took = agent.ended().await;
    // The unused one has 5 seconds, and nothing else takes long.
    assert!(took < Duration::from_secs(8), "{took:?}");
    let mut rest = String::new();
    events.read_to_string(&mut rest).await.unwrap();
    assert!(
        rest.ends_with("0\r\n\r\n"),
        "a stream has a normal end: {rest:?}"
    );
    while let Some(frame) = h2_events.body_mut().frame().await {
        frame.unwrap();
    }
    drop(h2_events);
    connection.await.unwrap().unwrap();
    let _ = timeout(PATIENCE, socket.read_u8()).await.unwrap();
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_ends_at_once_when_it_is_asked_again_or_loses_its_right() {
    for asked_again in [true, false] {
        let lab = Lab::new().await;
        let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
        let config = lab.agent_config(&gateway);
        let agent = lab.run_agent(config.clone());
        until_all_are_connected(&gateway, &config).await;
        let request = "GET /public/large HTTP/1.1\r\n";
        let _stuck = begin(&lab, gateway.visitor_address(), request).await;
        agent.stop.gently();
        until_an_agent_leaves(&lab).await;
        match asked_again {
            true => agent.stop.at_once(),
            false => gateway.allow(&[]).await.unwrap(),
        }
        let took = agent.ended().await;
        assert!(took < Duration::from_secs(3), "{asked_again}: {took:?}");
        gateway.shutdown().await;
    }
}

/// The relay brings a key's packets only to the agent that came last. The older one looks alive for a while.
#[tokio::test(flavor = "multi_thread")]
async fn over_the_relay_no_visitor_is_lost_when_the_newest_agent_leaves_soon() {
    let lab = Lab::new().await;
    let (gateway, config) = relay_only(&lab).await;
    let with_status = |name: &str| {
        let mut config = config.clone();
        config.status_socket = Some(lab.path(name));
        config
    };
    let mut older = lab.run_agent(with_status("older.sock"));
    older.until(Status::Connected).await;
    let mut newer = lab.run_agent(with_status("newer.sock"));
    newer.until(Status::Connected).await;
    newer.stop.gently();
    let ended = tokio::spawn(newer.ended());
    for _ in 0..40 {
        let visit = lab.visit(gateway.visitor_address(), SITE, get("/public"));
        let answer = timeout(Duration::from_secs(3), visit).await;
        let (status, _) = answer.expect("nobody hears it").unwrap();
        assert_eq!(status, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ended.is_finished());
    older.stop().await;
    gateway.shutdown().await;
}

/// The authority takes the order's connection and says nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_orders_no_certificate() {
    const NEW: &str = "new.example.com";
    let lab = Lab::new().await;
    let mut config = lab.gateway_config();
    config.agents[0].hostnames.push(NEW.into());
    let gateway = Gateway::start(config).await.unwrap();
    let authority = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = lab.agent_config(&gateway);
    let mut site = config.sites[0].clone();
    site.hostname = NEW.into();
    site.certificate = CertificateConfig::Acme(AcmeConfig {
        directory_url: format!("https://{}/dir", authority.local_addr().unwrap()),
        cache_dir: lab.path("acme"),
        ca_file: None,
        check_address: Some(gateway.visitor_address()),
    });
    config.sites.push(site);
    let mut agent = lab.run_agent(config);
    agent.until(Status::Connected).await;
    let (mut order, _) = timeout(PATIENCE, authority.accept())
        .await
        .unwrap()
        .unwrap();
    let request = "GET /public/large HTTP/1.1\r\n";
    let _stuck = begin(&lab, gateway.visitor_address(), request).await;
    agent.stop.gently();
    let mut hello = Vec::new();
    let ended = timeout(Duration::from_secs(3), order.read_to_end(&mut hello)).await;
    ended.expect("it goes on").unwrap();
    let again = timeout(Duration::from_secs(1), authority.accept()).await;
    assert!(again.is_err(), "it tries again");
    agent.stop.at_once();
    agent.ended().await;
    gateway.shutdown().await;
}

/// Some of its connections are still being made then, and hear that the key is not allowed. That is no error of an agent
/// that was told to stop.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_does_not_mind_a_refusal() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    for _ in 0..8 {
        let mut config = lab.agent_config(&gateway);
        config.connections = wire::MAX_CONNECTIONS.try_into().unwrap();
        let mut agent = lab.run_agent(config);
        agent.until(Status::Connected).await;
        agent.stop.gently();
        gateway.allow(&[]).await.unwrap();
        agent.ended().await;
        gateway.allow(&lab.gateway_config().agents).await.unwrap();
    }
    gateway.shutdown().await;
}

/// Without a limit it waits for nine times as long as the first packet and its answer were under way, and up to a minute.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_ends_soon_after_a_slow_line_was_cut() {
    const DELAY: Duration = Duration::from_millis(750);
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    let cut = CancellationToken::new();
    let line = bad_line_until(cut.clone(), gateway.quic_addresses()[0], DELAY, usize::MAX).await;
    config.gateway.addresses = vec![line.to_string()];
    let agent = lab.run_agent(config);
    // It has heard from the gateway twice then, so it knows how slow the line is. But it has no other way yet.
    tokio::time::sleep(DELAY * 4 + Duration::from_millis(400)).await;
    cut.cancel();
    agent.stop.at_once();
    let took = agent.ended().await;
    assert!(took < Duration::from_secs(8), "{took:?}");
    gateway.shutdown().await;
}

/// The names of its key change, so it would register again.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_leaves_does_not_come_back() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let config = lab.agent_config(&gateway);
    let agent = lab.run_agent(config.clone());
    // One that has asked to register before the agent leaves is still finished.
    until_all_are_connected(&gateway, &config).await;
    let request = "GET /public/large HTTP/1.1\r\n";
    let _stuck = begin(&lab, gateway.visitor_address(), request).await;
    agent.stop.gently();
    until_an_agent_leaves(&lab).await;
    let mut allowed = lab.gateway_config().agents;
    allowed[0].hostnames.push("new.example.com".into());
    gateway.allow(&allowed).await.unwrap();
    let ended = tokio::spawn(agent.ended());
    while !ended.is_finished() {
        assert!(gateway.served().is_empty());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(ended.await.unwrap() < Duration::from_secs(3));
    gateway.shutdown().await;
}

const OTHER: &str = "other.example.com";
const THIRD: &str = "third.example.com";

/// A gateway that allows three names, and the files for them.
async fn lab_with_three_names() -> (Lab, Gateway) {
    let lab = Lab::new().await;
    write_certificates(lab.dir.path(), &[SITE, OTHER, THIRD]);
    let mut config = lab.gateway_config();
    config.agents[0].hostnames = [SITE, OTHER, THIRD].map(Into::into).into();
    let gateway = Gateway::start(config).await.unwrap();
    (lab, gateway)
}

fn with_sites(lab: &Lab, gateway: &Gateway, names: &[&str]) -> EvapodConfig {
    let mut config = lab.agent_config(gateway);
    let site = config.sites.remove(0);
    config.sites = names
        .iter()
        .map(|name| SiteConfig {
            hostname: name.to_string(),
            certificate: CertificateConfig::Files(lab.certificate(name)),
            ..site.clone()
        })
        .collect();
    config
}

fn get_from(host: &str) -> http::request::Builder {
    Request::get("/public").header("host", host)
}

async fn until_served(lab: &Lab, gateway: SocketAddr, host: &str) {
    let served = async {
        while lab.visit(gateway, host, get_from(host)).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, served)
        .await
        .expect("the site is not served");
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_rules_hold_for_the_next_request_and_cut_nobody() {
    const DOWNLOAD: usize = 20 << 20;
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let address = gateway.visitor_address();
    let config = lab.agent_config(&gateway);
    let mut agent = lab.run_agent(config.clone());
    agent.until(Status::Connected).await;
    let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\nconnection: close\r\n");
    let (mut download, start) = begin(&lab, address, &request).await;
    let switch = "GET /public/stuck HTTP/1.1\r\nconnection: upgrade\r\nupgrade: websocket\r\n";
    let (mut websocket, switched) = begin(&lab, address, switch).await;
    assert!(switched.starts_with(b"HTTP/1.1 101"));
    let (mut open, _open) = h2(&lab, address, 1 << 20).await;
    assert_eq!(h2_get(&mut open, "/public").await.status(), StatusCode::OK);
    let status = h2_get(&mut open, "/added").await.status();
    assert_eq!(status, StatusCode::NOT_FOUND);

    let mut changed = config;
    changed.sites[0].rules = vec![IngressConfig {
        path: "/added".into(),
        origin: format!("http://{}", origin_that_says("the new one").await),
    }];
    agent.change(Some(changed));
    let holds = async {
        while h2_get(&mut open, "/added").await.status() != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(PATIENCE, holds).await.unwrap();
    let added = h2_get(&mut open, "/added").await.into_body();
    let added = added.collect().await.unwrap().to_bytes();
    assert_eq!(added, "the new one");
    let status = h2_get(&mut open, "/public").await.status();
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (received, end) = timeout(PATIENCE, read_on(&mut download)).await.unwrap();
    end.unwrap();
    let head = start.windows(4).position(|four| four == b"\r\n\r\n");
    assert_eq!(received + start.len() - head.unwrap() - 4, DOWNLOAD);
    let cut = timeout(Duration::from_secs(2), websocket.read_u8()).await;
    assert!(cut.is_err(), "the WebSocket ended: {cut:?}");
    assert_eq!(runs(&lab).await, (1, 0));
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configuration_with_a_mistake_changes_nothing() {
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;

    // Each has a good change first, and that is not made either.
    let changed = || {
        let mut config = with_sites(&lab, &gateway, &[SITE, OTHER]);
        config.sites[0].rules[0].path = "/elsewhere".into();
        config
    };
    let mut bad_rule = changed();
    bad_rule.sites[1].rules[0].origin = "https://127.0.0.1:1".into();
    let mut no_file = changed();
    no_file.sites[1].certificate = CertificateConfig::Files(lab.certificate("nobody"));
    let mut twice = changed();
    twice.sites[1].hostname = SITE.to_uppercase();
    let mut no_site = changed();
    no_site.sites.clear();
    let mut no_key = changed();
    no_key.secret_key_file = lab.path("nothing");
    // What it needs only at the next start counts too.
    let mut too_long = changed();
    too_long.transport.idle_timeout_ms = u64::MAX;
    let mut no_folder = changed();
    let new_folder = lab.path("new-folder");
    no_folder.sites[0].certificate = CertificateConfig::Acme(AcmeConfig {
        directory_url: "https://127.0.0.1:1/dir".into(),
        cache_dir: new_folder.clone(),
        ca_file: None,
        check_address: None,
    });
    no_folder.sites[1].certificate = CertificateConfig::Acme(AcmeConfig {
        directory_url: "https://127.0.0.1:1/dir".into(),
        cache_dir: lab.path("agent.key"),
        ca_file: None,
        check_address: None,
    });
    for (config, reason) in [
        (None, "agent.toml is not valid"),
        (Some(bad_rule), "must start with http://"),
        (Some(no_file), "nobody"),
        (Some(twice), "the site app.example.com is configured twice"),
        (Some(no_site), "names no site"),
        (Some(no_key), "nothing"),
        (Some(too_long), "idle_timeout_ms is too long"),
        (Some(no_folder), "is not a folder"),
    ] {
        agent.change(config);
        until_agent_says(&lab, |report| {
            let refused = report.health.refused_change.as_deref();
            refused.is_some_and(|why| why.contains(reason))
        })
        .await;
        let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
        assert_eq!(status, StatusCode::OK, "{reason}");
        assert_eq!(gateway.served(), [SITE]);
    }
    assert!(!new_folder.exists());

    agent.change(Some(changed()));
    until_served(&lab, address, OTHER).await;
    until_agent_says(&lab, |report| report.health.refused_change.is_none()).await;
    let (status, _) = lab.visit(address, SITE, get("/public")).await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_site_is_served_and_a_removed_one_is_not() {
    const DOWNLOAD: usize = 20 << 20;
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE, OTHER]));
    agent.until(Status::Connected).await;
    let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\n");
    let (mut download, start) = begin(&lab, address, &request).await;

    agent.change(Some(with_sites(&lab, &gateway, &[OTHER, THIRD])));
    // Whoever visits a site that stays notices nothing.
    let mut visits = 0;
    let changed = async {
        while runs(&lab).await != (1, 1) {
            let (status, _) = lab.visit(address, OTHER, get_from(OTHER)).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            visits += 1;
        }
    };
    timeout(PATIENCE, changed).await.unwrap();
    assert!(visits > 0);
    until_served(&lab, address, THIRD).await;
    let gone = lab.visit(address, SITE, get("/public")).await;
    assert!(gone.is_err(), "{gone:?}");
    until_agent_says(&lab, |report| {
        let names = report
            .sites
            .iter()
            .map(|site| (&*site.hostname, site.served));
        names.eq([(OTHER, true), (THIRD, true)])
    })
    .await;

    // What was under way at the removed site comes to its end.
    let (received, end) = timeout(PATIENCE, read_on(&mut download)).await.unwrap();
    end.unwrap();
    let head = start.windows(4).position(|four| four == b"\r\n\r\n");
    assert_eq!(received + start.len() - head.unwrap() - 4, DOWNLOAD);
    let one_is_left = async {
        while runs(&lab).await != (1, 0) || gateway.connections(OTHER) != 4 {
            let (status, _) = lab.visit(address, OTHER, get_from(OTHER)).await.unwrap();
            assert_eq!(status, StatusCode::OK);
        }
    };
    let one_is_left = timeout(Duration::from_secs(10), one_is_left).await;
    one_is_left.expect("the connections from before stay");
    assert_eq!(gateway.connections(SITE), 0);
    agent.stop().await;
    gateway.shutdown().await;
}

/// The gateway takes 16 connections of one key, and would close some to make room for more.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_with_many_connections_changes_its_sites_and_cuts_nobody() {
    const DOWNLOAD: usize = 6 << 20;
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let config = |connections: u8, names| EvapodConfig {
        connections: connections.try_into().unwrap(),
        ..with_sites(&lab, &gateway, names)
    };
    let until_all = async |name: &str, connections| {
        let there = async {
            while gateway.connections(name) != connections || runs(&lab).await != (1, 0) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(PATIENCE, there).await.unwrap();
    };
    let mut agent = lab.run_agent(config(12, &[SITE]));
    agent.until(Status::Connected).await;
    until_all(SITE, 12).await;
    // One on each connection.
    let mut downloads = Vec::new();
    for _ in 0..12 {
        let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\n");
        downloads.push(begin(&lab, address, &request).await.0);
    }
    agent.change(Some(config(12, &[SITE, OTHER])));
    until_served(&lab, address, OTHER).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for mut download in downloads {
        let (received, end) = timeout(PATIENCE, read_on(&mut download)).await.unwrap();
        end.unwrap();
        assert!(received > DOWNLOAD - 1024, "{received} bytes");
    }
    until_all(OTHER, 12).await;
    agent.stop().await;

    let all = wire::MAX_CONNECTIONS;
    let mut agent = lab.run_agent(config(all, &[SITE]));
    agent.until(Status::Connected).await;
    until_all(SITE, all.into()).await;
    agent.change(Some(config(all, &[SITE, OTHER])));
    until_all(OTHER, all.into()).await;
    agent.stop().await;
    gateway.shutdown().await;
}

/// The new connections need some round trips, and by then nothing is under way on the old ones any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_is_not_away_while_the_new_connections_are_made() {
    let (lab, gateway) = lab_with_three_names().await;
    let line = bad_line(gateway.quic_addresses()[0], Duration::from_millis(400), 0).await;
    let config = |names| {
        let mut config = with_sites(&lab, &gateway, names);
        config.gateway.addresses = vec![line.to_string()];
        config
    };
    let mut agent = lab.run_agent(config(&[SITE]));
    agent.until(Status::Connected).await;
    agent.change(Some(config(&[SITE, OTHER])));
    let changed = async {
        while gateway.connections(OTHER) == 0 {
            assert!(gateway.connections(SITE) > 0, "nobody serves the site");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, changed).await.unwrap();
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn there_are_never_more_than_two_sets_of_connections() {
    const DOWNLOAD: usize = 20 << 20;
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;
    let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\n");
    let (mut download, _) = begin(&lab, address, &request).await;
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, OTHER])));
    until_served(&lab, address, OTHER).await;

    agent.change(None);
    until_agent_says(&lab, |report| report.health.refused_change.is_some()).await;
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, THIRD])));
    // It has to wait, but there is nothing wrong with it.
    until_agent_says(&lab, |report| report.health.refused_change.is_none()).await;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        assert_eq!(runs(&lab).await, (1, 1));
        assert_eq!(gateway.connections(THIRD), 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let read = timeout(PATIENCE, read_on(&mut download)).await.unwrap();
    read.1.unwrap();
    until_served(&lab, address, THIRD).await;
    assert!(lab.visit(address, OTHER, get_from(OTHER)).await.is_err());
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_stops_during_a_change_finishes_what_is_under_way() {
    const DOWNLOAD: usize = 20 << 20;
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;
    let request = format!("GET /public/sized/{DOWNLOAD} HTTP/1.1\r\n");
    let (mut before, _) = begin(&lab, address, &request).await;
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, OTHER])));
    until_an_agent_leaves(&lab).await;
    let (mut after, _) = begin(&lab, address, &request).await;

    agent.stop.gently();
    let ended = tokio::spawn(agent.ended());
    tokio::time::sleep(Duration::from_secs(2)).await;
    for download in [&mut before, &mut after] {
        assert!(!ended.is_finished());
        let (received, end) = timeout(PATIENCE, read_on(download)).await.unwrap();
        end.unwrap();
        assert!(received > DOWNLOAD - 1024, "{received} bytes");
    }
    let ended = timeout(Duration::from_secs(5), ended).await;
    ended.expect("nothing is under way any more").unwrap();
    gateway.shutdown().await;
}

/// The gateway sends new visitors to the connections with the new sites, although those have nothing to finish.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_stops_during_a_change_still_takes_visitors() {
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;
    let stuck = begin(&lab, address, "GET /public/large HTTP/1.1\r\n").await;
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, OTHER])));
    until_an_agent_leaves(&lab).await;
    until_served(&lab, address, OTHER).await;
    until_agent_says(&lab, |report| report.leaves_after.is_none()).await;

    agent.stop.gently();
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        let visit = lab.visit(address, SITE, get_from(SITE));
        // Without an answer it would wait until the agent has gone.
        let visit = timeout(PATIENCE, visit).await;
        assert_eq!(visit.expect("nobody answers").unwrap().0, StatusCode::OK);
        until_agent_says(&lab, |report| report.leaves_after == Some(1)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(stuck);
    timeout(Duration::from_secs(5), agent.ended())
        .await
        .expect("nothing is under way any more");
    gateway.shutdown().await;
}

/// Here the gateway lets it serve none of the new sites, so no connection with them comes up.
#[tokio::test(flavor = "multi_thread")]
async fn the_connections_stay_until_there_is_one_with_the_new_sites() {
    const UNKNOWN: &str = "unknown.test";
    let (lab, gateway) = lab_with_three_names().await;
    write_certificates(lab.dir.path(), &[SITE, OTHER, THIRD, UNKNOWN]);
    let address = gateway.visitor_address();
    let agent = lab.run_agent(with_sites(&lab, &gateway, &[UNKNOWN]));
    let is_refused = |report: &AgentReport| {
        let problem = report.health.problem.as_deref();
        problem.is_some_and(|problem| problem.contains("accepted no host name"))
    };
    until_agent_says(&lab, is_refused).await;
    // Nobody has to leave first.
    agent.change(Some(with_sites(&lab, &gateway, &[SITE])));
    until_served(&lab, address, SITE).await;

    agent.change(Some(with_sites(&lab, &gateway, &[UNKNOWN])));
    until_agent_says(&lab, is_refused).await;
    let stays = async |time| {
        let start = std::time::Instant::now();
        while start.elapsed() < time {
            assert!(gateway.connections(SITE) > 0, "the agent has left");
            assert_eq!(runs(&lab).await.1, 0);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    stays(Duration::from_secs(7)).await;
    // The next change does not wait for the one that cannot be made.
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, OTHER])));
    until_served(&lab, address, OTHER).await;
    until_served(&lab, address, SITE).await;
    let is_over = async {
        while runs(&lab).await != (1, 0) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, is_over).await.unwrap();
    agent.stop().await;
    gateway.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_is_told_to_stop_at_once_does_so_during_a_change_too() {
    const UNKNOWN: &str = "unknown.test";
    let (lab, gateway) = lab_with_three_names().await;
    write_certificates(lab.dir.path(), &[SITE, OTHER, THIRD, UNKNOWN]);
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;
    // This change cannot be made, so it is under way for good.
    agent.change(Some(with_sites(&lab, &gateway, &[UNKNOWN])));
    until_agent_says(&lab, |report| report.health.problem.is_some()).await;
    agent.stop.at_once();
    // A connection that is just being made takes up to 3 seconds to end, as it does without a change.
    timeout(Duration::from_secs(4), agent.ended())
        .await
        .expect("it waits for the change");
    gateway.shutdown().await;
}

/// The gateway does not see certificates, so it need not hear of it.
#[tokio::test(flavor = "multi_thread")]
async fn renewed_certificate_files_are_shown_and_nobody_is_cut() {
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let config = with_sites(&lab, &gateway, &[SITE]);
    let mut agent = lab.run_agent(config.clone());
    agent.until(Status::Connected).await;
    let (mut open, _open) = h2(&lab, address, 1 << 20).await;
    let files = lab.certificate(SITE);
    write_certificates(lab.dir.path(), &[SITE]);
    // The key belongs to another certificate.
    let key = fs::read(&files.key_file).unwrap();
    fs::copy(lab.path(&format!("{OTHER}.key")), &files.key_file).unwrap();
    agent.change(Some(config.clone()));
    until_agent_says(&lab, |report| report.health.refused_change.is_some()).await;
    assert_eq!(h2_get(&mut open, "/public").await.status(), StatusCode::OK);

    fs::write(&files.key_file, key).unwrap();
    agent.change(Some(config));
    // The authority is a new one, so only the new certificate opens this.
    until_served(&lab, address, SITE).await;
    assert_eq!(h2_get(&mut open, "/public").await.status(), StatusCode::OK);
    assert_eq!(runs(&lab).await, (1, 0));
    agent.stop().await;
    gateway.shutdown().await;
}

/// As on a disk that is away: whoever opens this file waits for somebody to write into it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_does_not_answer_stops_nobody() {
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let mut config = with_sites(&lab, &gateway, &[SITE]);
    let agent = lab.run_agent(config.clone());
    until_all_are_connected(&gateway, &config).await;
    let blocks = lab.path("blocks");
    let made = std::process::Command::new("mkfifo").arg(&blocks).status();
    assert!(made.unwrap().success());
    let CertificateConfig::Files(files) = &mut config.sites[0].certificate else {
        panic!("it has files");
    };
    files.cert_file = blocks;
    agent.change(Some(config));
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(1) {
        let visit = lab.visit(address, SITE, get_from(SITE));
        // Without an answer it would wait for the file.
        let visit = timeout(PATIENCE, visit).await;
        assert_eq!(visit.expect("nobody answers").unwrap().0, StatusCode::OK);
    }
    agent.stop.at_once();
    timeout(Duration::from_secs(2), agent.ended())
        .await
        .expect("it waits for the file");
    gateway.shutdown().await;
}

/// An authority counts orders, so a file with a mistake must not cost one, and a site that is gone neither.
#[tokio::test(flavor = "multi_thread")]
async fn certificates_are_ordered_only_for_sites_that_are_served() {
    let (lab, gateway) = lab_with_three_names().await;
    let authority = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut agent = lab.run_agent(with_sites(&lab, &gateway, &[SITE]));
    agent.until(Status::Connected).await;
    let mut config = with_sites(&lab, &gateway, &[SITE, OTHER, THIRD]);
    config.sites[1].certificate = CertificateConfig::Acme(AcmeConfig {
        directory_url: format!("https://{}/dir", authority.local_addr().unwrap()),
        cache_dir: lab.path("acme"),
        ca_file: None,
        check_address: Some(gateway.visitor_address()),
    });
    let good = config.clone();
    config.sites[2].rules[0].origin = "nowhere".into();
    agent.change(Some(config));
    until_agent_says(&lab, |report| report.health.refused_change.is_some()).await;
    let asked = timeout(Duration::from_secs(1), authority.accept()).await;
    assert!(asked.is_err(), "it orders for a site that is not served");

    agent.change(Some(good));
    let asked = timeout(PATIENCE, authority.accept()).await;
    let (mut order, _) = asked.expect("no order").unwrap();
    agent.change(Some(with_sites(&lab, &gateway, &[SITE, THIRD])));
    let mut hello = Vec::new();
    let ended = timeout(PATIENCE, order.read_to_end(&mut hello)).await;
    ended.expect("it goes on").unwrap();
    let again = timeout(Duration::from_secs(2), authority.accept()).await;
    assert!(again.is_err(), "it tries again");
    agent.stop().await;
    gateway.shutdown().await;
}

/// Otherwise a change would double what one address can have.
#[tokio::test(flavor = "multi_thread")]
async fn requests_on_connections_from_before_a_change_count_as_well() {
    let (lab, gateway) = lab_with_three_names().await;
    let address = gateway.visitor_address();
    let config = |names| EvapodConfig {
        max_requests_per_address: serde_json::from_str("1").unwrap(),
        ..with_sites(&lab, &gateway, names)
    };
    let mut agent = lab.run_agent(config(&[SITE]));
    agent.until(Status::Connected).await;
    let request = "GET /public/large HTTP/1.1\r\n";
    let stuck = begin(&lab, address, request).await;
    agent.change(Some(config(&[SITE, OTHER])));
    until_served(&lab, address, OTHER).await;
    let visit = async || {
        let answer = lab.visit(address, OTHER, get_from(OTHER)).await;
        answer.unwrap().0
    };
    assert_eq!(visit().await, StatusCode::SERVICE_UNAVAILABLE);
    drop(stuck);
    let free = async {
        while visit().await != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(PATIENCE, free).await.unwrap();
    agent.stop().await;
    gateway.shutdown().await;
}

/// What an agent sends on its first stream after the registration, and what the gateway takes it for.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_end_of_its_stream_says_that_an_agent_leaves() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let key = keys::load(&lab.path("agent.key")).unwrap();
    let settings = TransportSettings::default();
    let endpoint = Endpoint::dialing(key, None, &settings).await.unwrap();
    let register = async |run: u64| {
        let addresses = gateway.quic_addresses();
        let connection = endpoint.connect(lab.gateway_id, addresses, None).await;
        let connection = connection.unwrap();
        let (mut send, mut recv) = connection.open().await.unwrap();
        let request = serde_json::json!({ "hostnames": [SITE], "run": run });
        wire::write_message(&mut send, &request).await.unwrap();
        let _: wire::Registered = wire::read_message(&mut recv).await.unwrap();
        (connection, send, recv)
    };
    let (resets, mut send, mut recv) = register(1).await;
    send.reset(0);
    let answer = timeout(Duration::from_millis(500), recv.read_chunk(1)).await;
    assert!(answer.is_err(), "the gateway took a reset for leaving");
    assert_eq!(runs(&lab).await, (1, 0));

    let (talks, mut send, _recv) = register(2).await;
    send.write_all(b"x").await.unwrap();
    assert!(is_unexpected(&talks).await);

    let (leaves, mut send, mut recv) = register(3).await;
    send.finish().unwrap();
    let answer = timeout(PATIENCE, recv.read_chunk(1)).await.unwrap();
    assert!(answer.unwrap().is_none());
    assert_eq!(runs(&lab).await, (1, 1));
    // A connection of the same run that comes later leaves too.
    let (later, _send, _recv) = register(3).await;
    assert_eq!(runs(&lab).await, (1, 1));
    // An agent takes 30 seconds at most. Whoever stays longer only wants to look like one that leaves.
    let start = std::time::Instant::now();
    assert!(
        timeout(Duration::from_secs(30), leaves.closed())
            .await
            .is_err()
    );
    assert!(is_unexpected(&leaves).await && is_unexpected(&later).await);
    assert!(start.elapsed() < Duration::from_secs(40));
    assert_eq!(runs(&lab).await, (1, 0));

    drop((resets, leaves));
    endpoint.close().await;
    gateway.shutdown().await;
}
