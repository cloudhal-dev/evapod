//! A gateway, an agent, an origin and a visitor in one process, on loopback.

use std::{
    convert::Infallible,
    fs,
    net::SocketAddr,
    num::NonZeroU8,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use evapod_core::{
    agent,
    config::{
        AllowedAgent, CertificateConfig, CertificateFiles, EvapodConfig, GatewayAddress,
        GatewayConfig, GatewayRelayConfig, IngressConfig, LimitsConfig, SiteConfig,
        TransportSettings,
    },
    connector::Status,
    gateway::Gateway,
    keys, transport, wire,
};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use iroh::EndpointId;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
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
    gateway_id: EndpointId,
    agent_id: EndpointId,
}

struct RunningAgent {
    status: watch::Receiver<Status>,
    stop: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl RunningAgent {
    async fn until(&mut self, wanted: Status) {
        let reached = self.status.wait_for(|status| *status == wanted);
        timeout(PATIENCE, reached).await.unwrap().unwrap();
    }

    async fn stop(self) {
        self.stop.cancel();
        timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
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

/// Answers with the request's headers, one per line.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async move {
                let mut text = format!("path: {}\n", request.uri());
                for (name, value) in request.headers() {
                    text += &format!("{name}: {}\n", value.to_str().unwrap());
                }
                if request.uri().path() == "/public/large" {
                    text = "x".repeat(LARGE);
                }
                Ok::<_, Infallible>(http::Response::new(Full::<Bytes>::from(text)))
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
    address
}

impl Lab {
    async fn new() -> Self {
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
            secret_key_file: self.path("gateway.key"),
            relay: None,
            limits: LimitsConfig {
                hello_timeout_ms: 300,
                ..Default::default()
            },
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
            connections: NonZeroU8::MIN,
            transport: TransportSettings::default(),
            sites: vec![SiteConfig {
                hostname: SITE.into(),
                certificate: CertificateConfig::Files(self.certificate(SITE)),
                rules: vec![IngressConfig {
                    path: "/public".into(),
                    origin: format!("http://{}", self.origin),
                }],
            }],
        }
    }

    fn run_agent(&self, config: EvapodConfig) -> RunningAgent {
        let (sender, status) = watch::channel(Status::Connecting);
        let stop = CancellationToken::new();
        RunningAgent {
            status,
            stop: stop.clone(),
            task: tokio::spawn(agent::run(config, sender, stop)),
        }
    }

    async fn handshake(
        &self,
        gateway: SocketAddr,
        server_name: &str,
    ) -> anyhow::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(transport::read_certificates(&self.path("ca.pem"))?);
        let config = ClientConfig::builder_with_provider(transport::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(gateway).await?;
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

#[tokio::test(flavor = "multi_thread")]
async fn a_visitor_that_sends_nothing_is_cut_off() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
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
async fn an_agent_with_several_connections_serves_on_all_of_them() {
    let lab = Lab::new().await;
    let gateway = Gateway::start(lab.gateway_config()).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    config.connections = NonZeroU8::new(3).unwrap();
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
    let endpoint = transport::builder(key, None, &TransportSettings::default())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let address = gateway
        .quic_addresses()
        .into_iter()
        .fold(iroh::EndpointAddr::new(lab.gateway_id), |address, ip| {
            address.with_ip_addr(ip)
        });
    let connection = endpoint.connect(address, wire::ALPN).await.unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    // It asks and refuses to hear the answer, so the gateway fails after it has added the name.
    recv.stop(0u32.into()).unwrap();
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
    // The relay's URL is part of the configuration, so its port must be known first.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let url: iroh::RelayUrl = format!("https://localhost:{port}").parse().unwrap();
    let mut config = lab.gateway_config();
    config.listen.set_port(port);
    config.relay = Some(GatewayRelayConfig {
        url: url.clone(),
        certificate: lab.certificate("localhost"),
        ca_file: Some(lab.path("ca.pem")),
    });
    let gateway = Gateway::start(config).await.unwrap();
    let mut config = lab.agent_config(&gateway);
    config.gateway.addresses.clear();
    config.gateway.relay_url = Some(url);
    config.gateway.relay_ca_file = Some(lab.path("ca.pem"));
    (gateway, config)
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
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut received = Vec::new();
    let end = timeout(PATIENCE, visitor.read_to_end(&mut received))
        .await
        .unwrap();
    assert!(end.is_err(), "a cut must not look like a normal end");
    assert!(received.len() < LARGE, "{} bytes", received.len());

    agent.stop().await;
    gateway.shutdown().await;
}
