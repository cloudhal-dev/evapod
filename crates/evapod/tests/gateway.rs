//! The command `evapod gateway` as a process.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use evapod_core::{
    state::{Invitation, State, now},
    status,
    transport::SecretKey,
};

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

const GOOD: &str = r#"
listen = "127.0.0.1:0"
quic_listen = "127.0.0.1:0"
secret_key_file = "key"
[join]
state_dir = "state"
addresses = ["127.0.0.1:443"]
"#;

/// A folder with this file, a key and an agent that joined for `app.example.com`.
fn folder(text: &str) -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    evapod_core::keys::create(&folder.path().join("key")).unwrap();
    fs::write(folder.path().join("gateway.toml"), text).unwrap();
    let state = State::open(&folder.path().join("state")).unwrap();
    let [invited, joined] = [(); 2].map(|()| SecretKey::generate().public());
    let invitation = Invitation {
        hostnames: vec!["app.example.com".into()],
        until: now() + 60,
    };
    state.invite(invited, &invitation).unwrap();
    state.join(&invited, joined).unwrap();
    folder
}

/// Whether it worked, and what it said.
fn evapod(folder: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_evapod"))
        .args(arguments)
        .current_dir(folder)
        .output()
        .unwrap();
    let said = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(said).unwrap())
}

fn agents(folder: &Path) -> usize {
    let state = State::open(&folder.join("state")).unwrap();
    state.load().unwrap().agents.len()
}

#[test]
fn an_invitation_names_a_host_and_says_what_is_wrong_with_it() {
    let folder = folder(GOOD);
    for (name, words) in [
        ("https://new.example.com/", "name it as new.example.com"),
        (
            "https://new.example.com:443/a?b#c",
            "name it as new.example.com",
        ),
        ("New.example.com", "name it as new.example.com"),
        ("new.example.com.", "name it as new.example.com"),
        ("not a name", "is not a host name"),
        ("*.example.com", "is not a host name"),
        ("https://", "is not a host name"),
        ("", "is not a host name"),
        ("https:/new.example.com", "is not a host name"),
        ("mailto:somebody@new.example.com", "is not a host name"),
        (
            "https://somebody:secret@new.example.com/",
            "is not a host name",
        ),
    ] {
        let (worked, said) = evapod(folder.path(), &["gateway", "invite", "gateway.toml", name]);
        assert!(!worked && said.contains(words), "{name}: {said}");
        assert!(!said.contains("revoke"), "{name}: {said}");
        assert!(
            !said.contains("evapod1-") && !said.contains("secret"),
            "{name}: {said}"
        );
    }
    let invite = |name| evapod(folder.path(), &["gateway", "invite", "gateway.toml", name]);
    let (worked, said) = invite("app.example.com");
    assert!(!worked && said.contains("revoke the other agent"), "{said}");
    assert!(invite("new.example.com").0);
}

#[test]
fn a_right_can_be_taken_although_the_file_has_a_mistake() {
    for (from, to) in [
        ("listen =", "liste ="),
        ("[join]", "[[agent]]\nkey = 1\n[join]"),
    ] {
        let folder = folder(&GOOD.replacen(from, to, 1));
        let revoke = |name| evapod(folder.path(), &["gateway", "revoke", "gateway.toml", name]);
        let (worked, said) = revoke("other.example.com");
        assert!(
            !worked && said.contains("nobody who joined has rights for other"),
            "{said}"
        );
        assert_eq!(agents(folder.path()), 1);
        // It is an error all the same: the file could give the name to somebody too.
        let (worked, said) = revoke("app.example.com");
        assert!(!worked && said.contains("revoked "), "{said}");
        assert!(
            said.contains("the rights in") && said.contains("[[agent]]"),
            "{said}"
        );
        assert!(said.contains("gateway.toml is not valid"), "{said}");
        assert_eq!(agents(folder.path()), 0, "{to}");
    }
}

#[test]
fn whoever_cannot_take_a_right_hears_what_to_do() {
    // In the last ones it cannot be sure which folder is meant.
    let twice = "state_dir = \"state\"\nstate_dir = \"other\"";
    for (from, to) in [
        ("state_dir", "stat_dir"),
        ("\"state\"", "\"elsewhere\"\nx = 1"),
        ("state_dir = \"state\"", twice),
        ("[join]", "[join]\nstate_dir = \"state\"\n[join]"),
        ("\"state\"", "\"state\"-new\""),
        (
            "quic_listen = \"127.0.0.1:0\"",
            "quic_listen = \"127.0.0.1:0",
        ),
    ] {
        let folder = folder(&GOOD.replacen(from, to, 1));
        let revoke = ["gateway", "revoke", "gateway.toml", "app.example.com"];
        let (worked, said) = evapod(folder.path(), &revoke);
        assert!(
            !worked && said.contains("nobody has lost a right"),
            "{said}"
        );
        assert!(said.contains("stop the gateway"), "{said}");
        assert_eq!(agents(folder.path()), 1);
        assert!(!folder.path().join("elsewhere").exists());
    }
}

#[test]
fn a_folder_that_somebody_may_not_read_is_not_blamed_on_the_file() {
    let folder = folder(&GOOD.replacen("listen =", "liste =", 1));
    let state = folder.path().join("state");
    let rights = |mode| fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
    rights(0);
    // Root may read everything.
    let is_root = fs::read_dir(&state).is_ok();
    let revoke = ["gateway", "revoke", "gateway.toml", "app.example.com"];
    let (worked, said) = evapod(folder.path(), &revoke);
    rights(0o700);
    assert!(
        !worked && (is_root || said.contains("ermission denied")),
        "{said}"
    );
    assert!(!said.contains("cannot see from"), "{said}");
}

/// Its log goes to a file here.
#[test]
fn a_mistake_in_the_file_does_not_hide_that_evapod_runs() {
    let folder = folder(GOOD);
    let file = folder.path().join("gateway.toml");
    let log = folder.path().join("log");
    let mut gateway = Command::new(env!("CARGO_BIN_EXE_evapod"))
        .args(["gateway", "gateway.toml"])
        .current_dir(folder.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let socket = status::socket(None, &folder.path().join("key"));
    until("it does not start", || socket.exists());
    fs::write(&file, GOOD.replace("quic_listen", "quic_liste")).unwrap();
    let (worked, said) = evapod(folder.path(), &["status", "gateway.toml"]);
    let (json_worked, json) = evapod(folder.path(), &["status", "--json", "gateway.toml"]);
    send("-TERM", &gateway);
    until("it does not stop", || gateway.try_wait().unwrap().is_some());
    assert!(!worked && !json_worked);
    assert!(said.contains("The gateway has been running for"), "{said}");
    for said in [&said, &json] {
        assert!(
            said.contains("could not start again with its file"),
            "{said}"
        );
        assert!(said.contains("unknown field `quic_liste`"), "{said}");
    }
    // When nothing runs, the mistake is all there is to say.
    let (_, said) = evapod(folder.path(), &["status", "gateway.toml"]);
    assert!(
        said.contains("quic_liste") && !said.contains("running"),
        "{said}"
    );

    let log = fs::read_to_string(&log).unwrap();
    assert!(log.contains("the gateway is running"), "{log}");
    assert!(!log.contains('\u{1b}'), "{log}");
}
