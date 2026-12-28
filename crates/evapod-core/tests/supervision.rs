//! The cloudflare connector against a stand-in for `cloudflared`: a shell script.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use evapod_core::{
    cloudflared::{self, Timing},
    config::CloudflareConfig,
    connector::Status,
    status::{self, Report},
};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "a-stand-in-token";

struct Run {
    dir: tempfile::TempDir,
    stop: CancellationToken,
    status: watch::Receiver<Status>,
    task: JoinHandle<anyhow::Result<()>>,
}

fn config(dir: &Path, script: &str) -> CloudflareConfig {
    let write = |name: &str, text: &str, mode| -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let out = dir.display();
    // Records how it was started, then does what the test asks for.
    let script = format!(
        "#!/bin/sh\necho $$ >> {out}/pids\necho \"$@\" > {out}/arguments\nenv > {out}/environment\n{script}\n"
    );
    CloudflareConfig {
        binary: write("cloudflared", &script, 0o755),
        token_file: write("token", TOKEN, 0o600),
        status_socket: None,
    }
}

fn start(script: &str) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), script);
    let timing = Timing {
        first_retry: Duration::from_millis(50),
        longest_retry: Duration::from_millis(200),
        stable: Duration::from_secs(60),
        grace: Duration::from_millis(1500),
    };
    let (sender, status) = watch::channel(Status::Connecting);
    let stop = CancellationToken::new();
    let task = tokio::spawn(cloudflared::run(config, timing, sender, stop.clone()));
    Run {
        dir,
        stop,
        status,
        task,
    }
}

impl Run {
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    async fn until(&self, what: impl Fn(&Self) -> bool) {
        let wait = async {
            while !what(self) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(20), wait).await.unwrap();
    }

    fn starts(&self) -> usize {
        self.read("pids").lines().count()
    }

    fn is_alive(&self) -> bool {
        let pids = self.read("pids");
        let pid = pids.lines().last().unwrap();
        let probe = std::process::Command::new("/bin/kill")
            .args(["-0", pid])
            .output();
        probe.unwrap().status.success()
    }

    async fn stop(self) -> (Duration, bool) {
        let start = Instant::now();
        self.stop.cancel();
        let alive = self.dir;
        timeout(Duration::from_secs(20), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let took = start.elapsed();
        let stopped = alive.path().join("stopped").exists();
        (took, stopped)
    }
}

#[tokio::test]
async fn the_token_is_in_no_argument_and_no_variable() {
    let run = start("echo ready > \"$(dirname \"$0\")/ready\"; exec sleep 60");
    run.until(|run| !run.read("ready").is_empty()).await;
    let environment = run.read("environment");
    assert_eq!(run.read("arguments").trim(), "tunnel --no-autoupdate run");
    assert!(!environment.contains(TOKEN));
    assert!(environment.contains("TUNNEL_TOKEN_FILE="));
    // Cargo sets this for every test; the child has no business with our environment.
    assert!(!environment.contains("CARGO_MANIFEST_DIR"));
    assert_eq!(*run.status.borrow(), Status::Connected);
    assert!(run.is_alive());
    run.stop().await;
}

#[tokio::test]
async fn a_child_that_ends_is_started_again() {
    let run = start("exit 1");
    run.until(|run| run.starts() >= 3).await;
    let socket = status::socket(None, &run.dir.path().join("token"));
    let Report::Cloudflare(told) = status::ask(&socket).await.unwrap() else {
        panic!("not cloudflared");
    };
    assert!(told.starts >= 3);
    assert!(told.health.problem.unwrap().contains("exit status: 1"));
    run.stop().await;
}

#[tokio::test]
async fn a_child_may_finish_its_work_when_asked_to_stop() {
    let script = "trap 'echo yes > \"$(dirname \"$0\")/stopped\"; exit 0' TERM\necho ready > \"$(dirname \"$0\")/ready\"\nwhile :; do sleep 0.05; done";
    let run = start(script);
    run.until(|run| !run.read("ready").is_empty()).await;
    let (_, stopped) = run.stop().await;
    assert!(stopped);
}

#[tokio::test]
async fn a_child_that_ignores_the_request_is_killed() {
    let script =
        "trap '' TERM\necho ready > \"$(dirname \"$0\")/ready\"\nwhile :; do sleep 0.05; done";
    let run = start(script);
    run.until(|run| !run.read("ready").is_empty()).await;
    let pid = run.read("pids").trim().to_owned();
    let (took, _) = run.stop().await;
    assert!(took >= Duration::from_millis(1400), "{took:?}");
    let probe = std::process::Command::new("/bin/kill")
        .args(["-0", &pid])
        .output();
    assert!(!probe.unwrap().status.success());
}

#[tokio::test]
async fn a_token_others_can_read_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), "exit 0");
    fs::set_permissions(&config.token_file, fs::Permissions::from_mode(0o644)).unwrap();
    let (sender, _status) = watch::channel(Status::Connecting);
    let result =
        cloudflared::run(config, Timing::default(), sender, CancellationToken::new()).await;
    assert!(result.unwrap_err().to_string().contains("chmod 600"));
}

#[tokio::test]
async fn a_binary_that_is_missing_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path(), "exit 0");
    config.binary = dir.path().join("nothing-here");
    let (sender, _status) = watch::channel(Status::Connecting);
    let result =
        cloudflared::run(config, Timing::default(), sender, CancellationToken::new()).await;
    assert!(result.unwrap_err().to_string().contains("cannot start"));
}
