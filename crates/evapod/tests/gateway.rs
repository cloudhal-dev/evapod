//! The command `evapod gateway` as a process.
#![cfg(unix)]

use std::{
    fs,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use evapod_core::status;

fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < Duration::from_secs(5), "{what}");
        sleep(Duration::from_millis(20));
    }
}

fn send(signal: &str, to: &Child) {
    let sent = Command::new("/bin/kill")
        .args([signal, &to.id().to_string()])
        .status();
    assert!(sent.unwrap().success());
}

/// As on a disk that is away: whoever opens this file waits for somebody to write into it.
#[test]
fn a_gateway_whose_file_does_not_answer_can_still_be_stopped() {
    let folder = tempfile::tempdir().unwrap();
    let (file, key) = (
        folder.path().join("gateway.toml"),
        folder.path().join("key"),
    );
    evapod_core::keys::create(&key).unwrap();
    let text =
        "listen = \"127.0.0.1:0\"\nquic_listen = \"127.0.0.1:0\"\nsecret_key_file = \"key\"\n";
    fs::write(&file, text).unwrap();
    let mut gateway = Command::new(env!("CARGO_BIN_EXE_evapod"))
        .arg("gateway")
        .arg(&file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let socket = status::socket(None, &key);
    until("it does not start", || socket.exists());
    fs::remove_file(&file).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&file)
            .status()
            .unwrap()
            .success()
    );
    // Before that it would end it.
    sleep(Duration::from_millis(500));
    send("-HUP", &gateway);
    sleep(Duration::from_millis(500));
    assert!(gateway.try_wait().unwrap().is_none());
    send("-TERM", &gateway);
    until("it waits for the file", || {
        gateway.try_wait().unwrap().is_some()
    });
}
