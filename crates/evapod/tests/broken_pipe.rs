use std::{fs, io, process::Command};

use clap::ValueEnum;
use clap_complete::Shell;
use evapod_core::transport::SecretKey;

fn evapod() -> Command {
    Command::new(env!("CARGO_BIN_EXE_evapod"))
}

fn ends_quietly(command: &mut Command) {
    // Close the pipe before the first write, even if the whole answer fits in it.
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    let output = command.stdout(writer).output().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{command:?}: {output:?}"
    );
}

fn gateway() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let key = SecretKey::generate().public();
    let config = format!(
        r#"
        listen = "127.0.0.1:443"
        quic_listen = "127.0.0.1:443"
        secret_key_file = "gateway.key"
        [[agent]]
        key = "{key}"
        hostnames = ["app.example.com"]
        "#
    );
    fs::write(dir.path().join("gateway.toml"), config).unwrap();
    dir
}

#[test]
fn completions_end_quietly_when_the_reader_closes_the_pipe() {
    for shell in Shell::value_variants() {
        ends_quietly(evapod().arg("completions").arg(shell.to_string()));
    }
}

#[test]
fn listing_agents_ends_quietly_when_the_reader_closes_the_pipe() {
    let dir = gateway();
    ends_quietly(
        evapod()
            .current_dir(dir.path())
            .args(["gateway", "agents", "gateway.toml"]),
    );
}

#[cfg(unix)]
#[test]
fn status_ends_quietly_when_the_reader_closes_the_pipe() {
    use std::os::unix::net::UnixListener;

    use evapod_core::status::{GatewayReport, Report};

    let dir = gateway();
    let socket = UnixListener::bind(dir.path().join("gateway.sock")).unwrap();
    let options = [None, Some("--json")];
    let server = std::thread::spawn(move || {
        let report = Report::Gateway(GatewayReport {
            key: SecretKey::generate().public(),
            since: 1,
            visitors: 0,
            relay: None,
            agents: vec![],
        });
        for _ in options {
            let (stream, _) = socket.accept().unwrap();
            serde_json::to_writer(stream, &report).unwrap();
        }
    });
    for option in options {
        ends_quietly(
            evapod()
                .current_dir(dir.path())
                .arg("status")
                .args(option)
                .arg("gateway.toml"),
        );
    }
    server.join().unwrap();
}
