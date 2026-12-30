//! The cloudflare connector against a stand-in for `cloudflared`: a shell script, for which the test
//! answers how many connections it has. The guard between the two is the real program.
#![cfg(unix)]

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use evapod_core::{
    cloudflared::{self, Timing, reach::Reach},
    config::{
        BandwidthConfig, CloudflareConfig, CloudflareSiteConfig, ConnectorConfig, IngressConfig,
    },
    connector::Status,
    reload::Reload,
    status::{self, CloudflareReport, Report},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "a-stand-in-token";
const SITE: &str = "app.example.com";
const PATIENCE: Duration = Duration::from_secs(60);
/// Runs until it is asked to stop.
const WAIT: &str = "exec sleep 60";

struct Run {
    dir: tempfile::TempDir,
    stop: CancellationToken,
    status: watch::Receiver<Status>,
    task: JoinHandle<anyhow::Result<()>>,
    /// What it finds when it reads its configuration again.
    file: Arc<Mutex<CloudflareConfig>>,
    reload: Reload,
}

fn write(path: &Path, text: &str, mode: u32) -> PathBuf {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    path.into()
}

fn config(dir: &Path, script: &str) -> CloudflareConfig {
    fs::write(dir.join("behaviour"), script).unwrap();
    fs::write(dir.join("version"), "2026.5.0").unwrap();
    let binary = dir.join("cloudflared");
    let stand_in = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stand-in.sh");
    std::os::unix::fs::symlink(stand_in, &binary).unwrap();
    CloudflareConfig {
        binary,
        token_file: write(&dir.join("token"), TOKEN, 0o600),
        status_socket: None,
        listen: "127.0.0.1:0".parse().unwrap(),
        waiting_bytes: None,
        max_requests_per_address: Default::default(),
        bandwidth: BandwidthConfig::default(),
        // Nothing listens there, so that no test asks the internet.
        check_address: Some("127.0.0.1:1".parse().unwrap()),
        check_ca_file: None,
        sites: vec![CloudflareSiteConfig {
            hostname: SITE.into(),
            certificate: None,
            rules: vec![IngressConfig {
                path: "/".into(),
                origin: "http://127.0.0.1:1".into(),
            }],
        }],
    }
}

fn timing() -> Timing {
    Timing {
        first_retry: Duration::from_millis(50),
        longest_retry: Duration::from_millis(200),
        stable: Duration::from_secs(60),
        grace: Duration::from_millis(1500),
        look: Duration::from_millis(20),
        look_at_names: Duration::from_millis(50),
        settle: Duration::from_millis(500),
        check_again: Duration::from_millis(100),
        check_soon: Duration::from_millis(100),
    }
}

fn start_with(script: &str, change: impl FnOnce(&mut CloudflareConfig)) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path(), script);
    change(&mut config);
    let (sender, status) = watch::channel(Status::Connecting);
    let stop = CancellationToken::new();
    let guard = env!("CARGO_BIN_EXE_evapod").into();
    let file = Arc::new(Mutex::new(config.clone()));
    let read = file.clone();
    let reload = Reload::new(move || Ok(ConnectorConfig::Cloudflare(read.lock().unwrap().clone())));
    let again = reload.clone();
    let task = cloudflared::run(config, guard, timing(), sender, stop.clone(), again);
    Run {
        dir,
        stop,
        status,
        task: tokio::spawn(task),
        file,
        reload,
    }
}

fn start(script: &str) -> Run {
    start_with(script, |_| {})
}

async fn until(what: impl AsyncFn() -> bool) {
    let wait = async {
        while !what().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(PATIENCE, wait).await.unwrap();
}

fn is_alive(pid: &str) -> bool {
    let probe = std::process::Command::new("/bin/kill")
        .args(["-0", pid.trim()])
        .output();
    probe.unwrap().status.success()
}

/// What the stand-in says on its status page.
#[derive(Default)]
struct Page {
    connections: AtomicU32,
    /// Name and service.
    entry: Mutex<Option<(String, String)>>,
}

async fn show(environment: &str, page: Arc<Page>) {
    let mut variables = environment.lines();
    let address = variables.find_map(|line| line.strip_prefix("TUNNEL_METRICS="));
    let bind = async {
        loop {
            // Another connection of these tests may have the port for a moment.
            match TcpListener::bind(address.unwrap()).await {
                Ok(listener) => return listener,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    };
    let listener = timeout(PATIENCE, bind).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let head = read_head(&mut stream).await;
            let body = if head.starts_with("get /ready ") {
                let number = page.connections.load(Ordering::Relaxed);
                format!(r#"{{"status":1,"readyConnections":{number},"connectorId":"x"}}"#)
            } else {
                assert!(head.starts_with("get /config "), "{head}");
                let entry = page.entry.lock().unwrap().clone();
                let entry = entry.map(|(name, service)| {
                    format!(r#"{{"hostname":"{name}","path":null,"service":"{service}"}},"#)
                });
                let entry = entry.unwrap_or_default();
                format!(
                    r#"{{"version":1,"config":{{"ingress":[{entry}{{"hostname":"","service":"http_status:404"}}]}}}}"#
                )
            };
            let answer = format!("HTTP/1.0 200 OK\r\n\r\n{body}\n");
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
}

impl Run {
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    async fn until_file(&self, name: &str) {
        until(async || !self.read(name).is_empty()).await;
    }

    async fn until_status(&mut self, wanted: Status) {
        let reached = self.status.wait_for(|status| *status == wanted);
        timeout(PATIENCE, reached).await.unwrap().unwrap();
    }

    fn starts(&self) -> usize {
        self.read("pids").lines().count()
    }

    async fn report(&self) -> CloudflareReport {
        let socket = status::socket(None, &self.dir.path().join("token"));
        match status::ask(&socket).await.unwrap() {
            Report::Cloudflare(report) => report,
            _ => panic!("not cloudflared"),
        }
    }

    /// Where `cloudflared` has to bring the visitors.
    async fn entrance(&self) -> SocketAddr {
        self.until_file("pids").await;
        let service = self.report().await.service;
        service.strip_prefix("http://").unwrap().parse().unwrap()
    }

    async fn connected(&mut self) -> Arc<Page> {
        self.until_file("pids").await;
        let page = Arc::new(Page::default());
        page.connections.store(4, Ordering::Relaxed);
        show(&self.read("environment"), page.clone()).await;
        self.until_status(Status::Connected).await;
        page
    }

    async fn stop(self) -> (Duration, bool) {
        let start = Instant::now();
        self.stop.cancel();
        let ended = timeout(PATIENCE, self.task).await;
        ended.unwrap().unwrap().unwrap();
        let took = start.elapsed();
        let stopped = self.dir.path().join("stopped").exists();
        (took, stopped)
    }

    async fn error(self) -> String {
        let ended = timeout(PATIENCE, self.task).await;
        format!("{:#}", ended.unwrap().unwrap().unwrap_err())
    }
}

#[tokio::test]
async fn the_token_is_in_no_argument_and_no_variable() {
    let run = start(WAIT);
    run.until_file("pids").await;
    let environment = run.read("environment");
    assert_eq!(
        run.read("arguments").trim(),
        "tunnel --config /dev/null --no-autoupdate run"
    );
    assert!(!environment.contains(TOKEN));
    assert!(environment.contains("TUNNEL_TOKEN_FILE="));
    // Cargo sets this for every test; the child has no business with our environment.
    assert!(!environment.contains("CARGO_MANIFEST_DIR"));
    run.stop().await;
}

#[tokio::test]
async fn connected_means_connected_to_cloudflare() {
    let script =
        "echo '2026-12-29T10:00:00Z ERR Unauthorized: Invalid tunnel secret' >&2; exec sleep 60";
    let mut run = start(script);
    run.until_file("pids").await;
    until(async || run.report().await.health.problem.is_some()).await;
    let report = run.report().await;
    assert_eq!(report.health.state, Status::Connecting);
    let problem = report.health.problem.unwrap();
    assert_eq!(problem, "Unauthorized: Invalid tunnel secret");

    let page = run.connected().await;
    let report = run.report().await;
    assert_eq!((report.connections, report.health.problem), (4, None));
    assert_eq!(report.version, "2026.5.0");

    page.connections.store(0, Ordering::Relaxed);
    run.until_status(Status::Waiting).await;
    page.connections.store(1, Ordering::Relaxed);
    run.until_status(Status::Connected).await;
    assert_eq!(run.starts(), 1);
    run.stop().await;
}

#[tokio::test]
async fn a_child_that_ends_is_started_again() {
    let run = start("echo '2026-12-29T10:00:00Z ERR no such tunnel' >&2; exit 3");
    until(async || run.starts() >= 3).await;
    assert!(run.report().await.starts >= 3);
    // While the next one runs, its own words are there without the status.
    let problem = async || run.report().await.health.problem.unwrap();
    assert!(problem().await.contains("no such tunnel"));
    until(async || problem().await == "cloudflared ended (exit status: 3): no such tunnel").await;
    run.stop().await;
}

#[tokio::test]
async fn a_child_may_finish_its_work_when_asked_to_stop() {
    let script = "trap 'echo yes > $here/stopped; exit 0' TERM\necho ready > $here/ready\nwhile :; do sleep 0.05; done";
    let run = start(script);
    run.until_file("ready").await;
    let (_, stopped) = run.stop().await;
    assert!(stopped);
}

#[tokio::test]
async fn a_child_that_ignores_the_request_is_killed() {
    let script = "trap '' TERM\necho ready > $here/ready\nwhile :; do sleep 0.05; done";
    let run = start(script);
    run.until_file("ready").await;
    let pid = run.read("pids");
    let (took, _) = run.stop().await;
    assert!(took >= Duration::from_millis(1400), "{took:?}");
    assert!(!is_alive(&pid));
}

/// Whoever is short of memory may kill only the guard. Without it, `cloudflared` would run on beside the next.
#[tokio::test]
async fn no_child_outlives_a_killed_guard() {
    let run = start(WAIT);
    run.until_file("pids").await;
    let pids = || std::fs::read_to_string(run.dir.path().join("pids")).unwrap();
    let first = pids();
    let first = first.lines().next().unwrap();
    let parent = std::process::Command::new("/bin/ps")
        .args(["-o", "ppid=", "-p", first])
        .output()
        .unwrap();
    let parent = String::from_utf8(parent.stdout).unwrap();
    let killed = std::process::Command::new("/bin/kill")
        .args(["-KILL", parent.trim()])
        .status();
    assert!(killed.unwrap().success());
    until(async || pids().lines().count() > 1).await;
    assert!(!is_alive(first));
    run.stop().await;
}

/// The whole program, killed in a way that it cannot notice.
#[tokio::test]
async fn no_child_outlives_a_killed_evapod() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), WAIT);
    let text = format!(
        r#"
        [connector]
        kind = "cloudflare"
        binary = {:?}
        token_file = {:?}
        listen = "127.0.0.1:0"
        check_address = "127.0.0.1:1"
        [[connector.site]]
        hostname = "{SITE}"
        ingress = [{{ origin = "http://127.0.0.1:1" }}]
        "#,
        config.binary, config.token_file
    );
    let file = write(&dir.path().join("agent.toml"), &text, 0o600);
    let mut evapod = tokio::process::Command::new(env!("CARGO_BIN_EXE_evapod"))
        .arg("run")
        .arg(file)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pids = || fs::read_to_string(dir.path().join("pids")).unwrap_or_default();
    until(async || !pids().is_empty()).await;
    assert!(is_alive(&pids()));
    evapod.kill().await.unwrap();
    until(async || !is_alive(&pids())).await;
}

#[tokio::test]
async fn what_cannot_work_stops_the_start() {
    let readable = start_with(WAIT, |config| {
        write(&config.token_file, TOKEN, 0o644);
    });
    assert!(readable.error().await.contains("chmod 600"));

    let empty = start_with(WAIT, |config| {
        write(&config.token_file, "\n", 0o600);
    });
    assert!(empty.error().await.contains("is empty"));

    let missing = start_with(WAIT, |config| config.binary = "/nothing/here".into());
    let error = missing.error().await;
    assert!(error.contains("cannot start /nothing/here"), "{error}");

    let old = start_with(WAIT, |config| {
        fs::write(config.binary.with_file_name("version"), "2025.9.1").unwrap();
    });
    let error = old.error().await;
    assert!(
        error.contains("is version 2025.9.1, and evapod needs 2026.5.0"),
        "{error}"
    );

    let open = start_with(WAIT, |config| config.listen = "0.0.0.0:0".parse().unwrap());
    assert!(open.error().await.contains("only this machine reaches"));

    let nothing = start_with(WAIT, |config| config.sites.clear());
    assert!(nothing.error().await.contains("names no site"));
}

/// Answers every request with its own head and body, or takes a WebSocket and sends back what comes.
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                if head.contains("upgrade: websocket") {
                    let switch = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
                    stream.write_all(switch.as_bytes()).await.unwrap();
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                    return;
                }
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "));
                let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
                stream.read_exact(&mut body).await.unwrap();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{head}",
                    head.len() + body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            });
        }
    });
    address
}

async fn read_head(stream: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

/// One request the way `cloudflared` sends it, and the whole answer.
async fn ask(entrance: SocketAddr, head: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(entrance).await.unwrap();
    let head = format!("{head}\r\nconnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    timeout(PATIENCE, read).await.unwrap().unwrap();
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn visitors_from_cloudflare_get_the_rules_of_the_site() {
    let origin = origin().await;
    let run = start_with(WAIT, |config| {
        config.sites[0].rules = vec![IngressConfig {
            path: "/public".into(),
            origin: format!("http://{origin}"),
        }];
    });
    let entrance = run.entrance().await;

    let from =
        "cf-connecting-ip: 192.0.2.7\r\nx-forwarded-for: 198.51.100.1\r\nx-forwarded-proto: http";
    let answer = ask(
        entrance,
        &format!("GET /public HTTP/1.1\r\nhost: {SITE}\r\n{from}"),
        b"",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(
        answer.contains("x-forwarded-for: 192.0.2.7\r\n"),
        "{answer}"
    );
    assert!(answer.contains("x-forwarded-proto: http\r\n"), "{answer}");
    assert!(!answer.contains("198.51.100.1"), "{answer}");
    assert!(!answer.contains("cf-connecting-ip"), "{answer}");

    let body = "x".repeat(300_000);
    let head = format!(
        "POST /public HTTP/1.1\r\nhost: {SITE}\r\n{from}\r\ncontent-length: {}",
        body.len()
    );
    assert!(ask(entrance, &head, body.as_bytes()).await.ends_with(&body));

    let other_path = ask(
        entrance,
        &format!("GET /private HTTP/1.1\r\nhost: {SITE}\r\n{from}"),
        b"",
    )
    .await;
    assert!(other_path.starts_with("HTTP/1.1 404"), "{other_path}");
    let other_name = ask(
        entrance,
        &format!("GET /public HTTP/1.1\r\nhost: other.example.com\r\n{from}"),
        b"",
    )
    .await;
    assert!(other_name.starts_with("HTTP/1.1 404"), "{other_name}");
    assert_eq!(run.report().await.requests, 3);
    run.stop().await;
}

/// The names are in the DNS at Cloudflare, so `cloudflared` need not hear of a change.
#[tokio::test]
async fn sites_and_rules_change_while_cloudflared_runs_on() {
    const NEW: &str = "new.example.com";
    let origin = origin().await;
    let run = start(WAIT);
    let entrance = run.entrance().await;
    let from = "cf-connecting-ip: 192.0.2.7\r\nx-forwarded-proto: https";
    let status = async |host: &str, path: &str| {
        let head = format!("GET {path} HTTP/1.1\r\nhost: {host}\r\n{from}");
        let answer = ask(entrance, &head, b"").await;
        answer[9..12].to_owned()
    };
    // Nothing listens there.
    assert_eq!(status(SITE, "/").await, "502");
    let head = format!(
        "GET /socket HTTP/1.1\r\nhost: {SITE}\r\n{from}\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n"
    );

    let change = async |change: &dyn Fn(&mut CloudflareConfig)| {
        change(&mut run.file.lock().unwrap());
        run.reload.ask();
    };
    let mut rules = vec![IngressConfig {
        path: "/".into(),
        origin: format!("http://{origin}"),
    }];
    change(&|config| config.sites[0].rules = rules.clone()).await;
    until(async || status(SITE, "/").await == "200").await;
    let mut websocket = TcpStream::connect(entrance).await.unwrap();
    websocket.write_all(head.as_bytes()).await.unwrap();
    assert!(read_head(&mut websocket).await.contains(" 101 "));

    // A mistake in one site, so the good change of the other is not made either.
    change(&|config| {
        config.sites[0].rules.clear();
        config.sites.push(CloudflareSiteConfig {
            hostname: NEW.into(),
            certificate: None,
            rules: vec![IngressConfig {
                path: "/".into(),
                origin: "nowhere".into(),
            }],
        });
    })
    .await;
    until(async || run.report().await.health.refused_change.is_some()).await;
    assert_eq!(status(SITE, "/").await, "200");
    assert_eq!(status(NEW, "/").await, "404");
    let refused = async |words: &str| {
        until(async || {
            let refused = run.report().await.health.refused_change;
            refused.is_some_and(|why| why.contains(words))
        })
        .await;
    };
    change(&|config| {
        config.sites[1].rules = rules.clone();
        config.listen = "0.0.0.0:0".parse().unwrap();
    })
    .await;
    refused("only this machine reaches").await;
    assert_eq!(status(NEW, "/").await, "404");

    rules[0].path = "/new".into();
    change(&|config| {
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.sites.remove(0);
        config.sites[0].rules = rules.clone();
    })
    .await;
    until(async || status(NEW, "/new").await == "200").await;
    assert_eq!(status(SITE, "/").await, "404");
    let report = run.report().await;
    let names: Vec<_> = report.sites.iter().map(|site| &*site.hostname).collect();
    assert_eq!((names, report.starts), (vec![NEW], 1));
    until(async || run.report().await.health.refused_change.is_none()).await;
    websocket.write_all(b"still here").await.unwrap();
    let mut said = [0; 10];
    let read = timeout(PATIENCE, websocket.read_exact(&mut said)).await;
    read.unwrap().unwrap();
    assert_eq!(&said, b"still here");
    run.stop().await;
}

/// The whole program, as a service manager would do it.
#[tokio::test]
async fn sighup_makes_evapod_read_its_file_again() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), WAIT);
    let write_file = |names: &[&str]| {
        let mut text = format!(
            "[connector]\nkind = \"cloudflare\"\nbinary = {:?}\ntoken_file = \"token\"\n\
             listen = \"127.0.0.1:0\"\ncheck_address = \"127.0.0.1:1\"\n",
            config.binary
        );
        for name in names {
            text += &format!(
                "[[connector.site]]\nhostname = \"{name}\"\ningress = [{{ origin = \"http://127.0.0.1:1\" }}]\n"
            );
        }
        write(&dir.path().join("agent.toml"), &text, 0o600)
    };
    let file = write_file(&[SITE]);
    let mut evapod = tokio::process::Command::new(env!("CARGO_BIN_EXE_evapod"))
        .arg("run")
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(fs::File::create(dir.path().join("log")).unwrap())
        .stderr(fs::File::create(dir.path().join("errors")).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pids = || fs::read_to_string(dir.path().join("pids")).unwrap_or_default();
    until(async || !pids().is_empty()).await;
    write(&dir.path().join("token"), "another-token", 0o600);
    write_file(&[SITE, "new.example.com"]);
    let hang_up = std::process::Command::new("/bin/kill")
        .args(["-HUP", &evapod.id().unwrap().to_string()])
        .status();
    assert!(hang_up.unwrap().success());
    let socket = status::socket(None, &dir.path().join("token"));
    until(async || match status::ask(&socket).await {
        Ok(Report::Cloudflare(report)) => report.sites.len() == 2,
        _ => false,
    })
    .await;
    assert!(evapod.try_wait().unwrap().is_none());
    assert_eq!(pids().lines().count(), 1);
    // The file has the same name, but the token in it is another one.
    until(async || {
        let said = ["log", "errors"].map(|file| fs::read_to_string(dir.path().join(file)).unwrap());
        let mut lines = said.iter().flat_map(|said| said.lines());
        lines.any(|line| line.contains("needs a restart") && line.contains("token_file"))
    })
    .await;
}

/// It must not reach the origin as if it came from this machine, which many origins trust.
#[tokio::test]
async fn a_request_without_a_visitors_address_is_refused() {
    let origin = origin().await;
    let run = start_with(WAIT, |config| {
        config.sites[0].rules[0].origin = format!("http://{origin}");
    });
    let entrance = run.entrance().await;
    let twice = "\r\ncf-connecting-ip: 192.0.2.7\r\ncf-connecting-ip: 192.0.2.8";
    for claim in [
        "",
        "\r\ncf-connecting-ip: nobody",
        twice,
        "\r\nx-forwarded-for: 192.0.2.7",
    ] {
        let answer = ask(
            entrance,
            &format!("GET / HTTP/1.1\r\nhost: {SITE}{claim}"),
            b"",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{claim:?}: {answer}");
    }
    run.stop().await;
}

#[tokio::test]
async fn a_websocket_passes() {
    let origin = origin().await;
    let run = start_with(WAIT, |config| {
        config.sites[0].rules[0].origin = format!("http://{origin}");
    });
    let mut stream = TcpStream::connect(run.entrance().await).await.unwrap();
    let head = format!(
        "GET /chat HTTP/1.1\r\nhost: {SITE}\r\ncf-connecting-ip: 2001:db8::7\r\nconnection: upgrade\r\n\
         upgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let answer = timeout(PATIENCE, read_head(&mut stream)).await.unwrap();
    assert!(answer.starts_with("http/1.1 101"), "{answer}");
    stream.write_all(b"are you there?").await.unwrap();
    let mut echo = [0; 14];
    let read = stream.read_exact(&mut echo);
    timeout(PATIENCE, read).await.unwrap().unwrap();
    assert_eq!(&echo, b"are you there?");
    run.stop().await;
}

/// Ends TLS as Cloudflare does and brings the visitors to `entrance`.
async fn edge(
    dir: &Path,
    entrance: watch::Receiver<SocketAddr>,
    visits: Arc<AtomicU32>,
) -> SocketAddr {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new([]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fs::write(dir.join("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new([SITE.to_owned()]).unwrap();
    let certificate = params.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = evapod_core::transport::crypto_provider();
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            visits.fetch_add(1, Ordering::Relaxed);
            let accept = TlsAcceptor::from(Arc::new(tls.clone())).accept(stream);
            let entrance = *entrance.borrow();
            tokio::spawn(async move {
                let mut visitor = accept.await.unwrap();
                let mut tunnel = TcpStream::connect(entrance).await.unwrap();
                let _ = copy_bidirectional(&mut visitor, &mut tunnel).await;
            });
        }
    });
    address
}

#[tokio::test]
async fn it_finds_out_whether_visitors_arrive_here() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = origin().await;
    let (lead, entrance) = watch::channel(elsewhere);
    let visits = Arc::new(AtomicU32::new(0));
    let edge = edge(outside.path(), entrance, visits.clone()).await;
    let mut run = start_with(WAIT, |config| {
        config.check_address = Some(edge);
        config.check_ca_file = Some(outside.path().join("ca.pem"));
    });
    let entrance = run.entrance().await;
    assert_eq!(run.report().await.sites[0].reach, Reach::Unknown);
    let page = run.connected().await;
    let reach = async || run.report().await.sites[0].reach.clone();
    let until_not = async |part: &str| {
        until(async || matches!(reach().await, Reach::No(why) if why.contains(part))).await;
    };

    // The DNS would remember a question that comes too early.
    until_not("has no entry for this name").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(visits.load(Ordering::Relaxed), 0);

    let lead_to = |service: String| {
        *page.entry.lock().unwrap() = Some((SITE.into(), service));
    };
    lead_to("http://127.0.0.1:9".into());
    until_not("leads this name to http://127.0.0.1:9, not to").await;
    lead_to(format!("http://{entrance}"));
    until_not("something else answers there").await;

    // A login in front of the site is no fault, but it does not hide one either.
    let login = TcpListener::bind("127.0.0.1:0").await.unwrap();
    lead.send(login.local_addr().unwrap()).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = login.accept().await.unwrap();
            read_head(&mut stream).await;
            let answer = "HTTP/1.1 302 Found\r\nserver: cloudflare\r\nlocation: https://team.cloudflareaccess.com/\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    until(async || matches!(reach().await, Reach::Guarded(_))).await;
    lead_to("http://127.0.0.1:9".into());
    until_not("leads this name to http://127.0.0.1:9, not to").await;
    lead_to(format!("http://{entrance}"));

    lead.send(entrance).unwrap();
    until(async || reach().await == Reach::Here).await;
    // The question is not a visitor.
    assert_eq!(run.report().await.requests, 0);
    run.stop().await;
}
