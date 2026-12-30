//! `evapod check` tells about a file and leaves no trace.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use evapod_core::transport::SecretKey;

fn write(folder: &Path, name: &str, text: &str) {
    let file = folder.join(name);
    fs::write(&file, text).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
}

/// What it says, and whether that is an error.
fn check(folder: &Path, text: &str) -> (bool, String) {
    write(folder, "evapod.toml", text);
    let before = names(folder);
    let output = Command::new(env!("CARGO_BIN_EXE_evapod"))
        .args(["check", "evapod.toml"])
        .current_dir(folder)
        .output()
        .unwrap();
    assert_eq!(names(folder), before);
    let said = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(said).unwrap())
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.collect();
    names.sort();
    names
}

fn folder() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    write(folder.path(), "key", &SecretKey::generate().to_hex());
    write(folder.path(), "token", "a-stand-in-token");
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(["app.example.com".to_owned()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    write(folder.path(), "cert.pem", &certificate.pem());
    write(folder.path(), "key.pem", &key.serialize_pem());
    folder
}

fn is_valid(folder: &Path, text: &str) {
    assert_eq!(check(folder, text), (true, "evapod.toml is valid\n".into()));
}

/// Each change of the good text has to give an error with these words.
fn each_is_refused(folder: &Path, good: &str, mistakes: &[(&str, &str, &str)]) {
    is_valid(folder, good);
    for (from, to, words) in mistakes {
        assert!(good.contains(from), "{from}");
        let (is_valid, said) = check(folder, &good.replace(from, to));
        assert!(!is_valid && said.contains(words), "{to}: {said}");
        assert!(said.matches("the site ").count() < 2, "{said}");
    }
}

#[test]
fn a_mistake_in_the_file_of_an_agent_is_found() {
    let folder = folder();
    let id = SecretKey::generate().public();
    let good = format!(
        r#"
        [connector]
        kind = "evapod"
        secret_key_file = "key"
        gateway = {{ id = "{id}", addresses = ["192.0.2.1:443"] }}
        [[connector.site]]
        hostname = "app.example.com"
        certificate = {{ from = "files", cert_file = "cert.pem", key_file = "key.pem" }}
        ingress = [{{ path = "/", origin = "http://127.0.0.1:3000" }}]
        [[connector.site]]
        hostname = "new.example.com"
        certificate = {{ from = "acme", directory_url = "https://192.0.2.1/dir", cache_dir = "acme" }}
        ingress = []
        "#
    );
    each_is_refused(
        folder.path(),
        &good,
        &[
            ("\"key\"", "\"nothing\"", "nothing"),
            ("\"cert.pem\"", "\"nothing\"", "the site app.example.com"),
            (
                "http://127.0.0.1:3000",
                "127.0.0.1:3000",
                "the site app.example.com",
            ),
            ("new.example.com", "App.example.com", "configured twice"),
            ("new.example.com", "not a name", "is not a host name"),
            (
                "ingress = []",
                "ingres = []",
                "from line 13 on: unknown field `ingres`",
            ),
            (
                "192.0.2.1:443",
                "gateway.example.com",
                "in line 5, `connector.gateway.addresses`: each address needs",
            ),
            ("192.0.2.1:443", "192.0.2.1:", "a port"),
            ("192.0.2.1:443", "https://gateway.example.com:443", "a port"),
            ("192.0.2.1:443", ":443", "a name or an IP address"),
            (
                &id.to_string(),
                "123",
                "in line 5, `connector.gateway.id`: ",
            ),
            (
                "ingress = [{",
                "ingress = 7 #",
                "in line 9, `connector.site.ingress`: ",
            ),
            (
                "cache_dir = \"acme\"",
                "cache_dir = \"key\"",
                "is not a folder",
            ),
            (
                "gateway = {",
                "transport = { idle_timeout_ms = 9000000000000000000 }\ngateway = {",
                "idle_timeout_ms is too long",
            ),
            (
                "gateway = {",
                "gateway = { relay_url = \"https://192.0.2.1\", relay_ca_file = \"nothing\",",
                "nothing",
            ),
        ],
    );
    // Nobody reads it without a relay, and `evapod run` does not either.
    let unused = "gateway = { relay_ca_file = \"nothing\",";
    is_valid(folder.path(), &good.replace("gateway = {", unused));
}

/// They go into the log and into the status, and people send those to others.
#[test]
fn no_message_repeats_a_secret() {
    let folder = folder();
    let id = SecretKey::generate().public();
    let good = format!(
        r#"
        [connector]
        kind = "evapod"
        secret_key_file = "key"
        gateway = {{ id = "{id}", addresses = [] }}
        [[connector.site]]
        hostname = "app.example.com"
        certificate = {{ from = "files", cert_file = "cert.pem", key_file = "key.pem" }}
        ingress = [{{ origin = "http://127.0.0.1:3000" }}]
        "#
    );
    is_valid(folder.path(), &good);
    let with = |line: &str| good.replace("kind =", &format!("{line}\nkind ="));
    for text in [
        SecretKey::generate().to_hex(),
        good.replace("http://", "https://somebody:a-secret@"),
        good.replace("http://", "http://somebody:a-secret@"),
        good.replace("3000", "3000/hook?token=a-secret"),
        good.replace(
            "\"key\"",
            &format!("\"{}\"", SecretKey::generate().to_hex()),
        ),
        with("connections = \"a-secret\""),
        with("token = \"a-secret\""),
        with("a-secret"),
    ] {
        let (is_valid, said) = check(folder.path(), &text);
        assert!(!is_valid);
        let of_key = |c: char| c.is_ascii_hexdigit();
        let is_key = said.split(|c| !of_key(c)).any(|word| word.len() >= 64);
        assert!(!is_key && !said.contains("a-secret"), "{said}");
    }
    let (_, said) = check(folder.path(), &with("token = 1"));
    assert!(
        said.contains("from line 3 on: unknown field `token`"),
        "{said}"
    );
}

/// A disk that is away answers as little as this.
#[test]
fn a_file_that_does_not_answer_ends_with_an_error() {
    let folder = folder();
    let file = folder.path().join("blocks");
    let made = Command::new("mkfifo").arg(&file).status().unwrap();
    assert!(made.success());
    let output = Command::new(env!("CARGO_BIN_EXE_evapod"))
        .arg("check")
        .arg(file)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("takes too long"), "{said}");
}

#[test]
fn a_mistake_in_the_file_for_cloudflared_is_found() {
    let folder = folder();
    each_is_refused(
        folder.path(),
        r#"
        [connector]
        kind = "cloudflare"
        token_file = "token"
        listen = "127.0.0.1:2001"
        [[connector.site]]
        hostname = "app.example.com"
        ingress = [{ path = "/", origin = "http://127.0.0.1:3000" }]
        "#,
        &[
            ("\"token\"", "\"nothing\"", "nothing"),
            (
                "127.0.0.1:2001",
                "0.0.0.0:2001",
                "only this machine reaches",
            ),
            ("http://", "https://", "the site app.example.com"),
            ("\"127.0.0.1:2001\"", "7", "in line 5, `connector.listen`: "),
        ],
    );
}

#[test]
fn a_mistake_in_the_file_of_a_gateway_is_found() {
    let folder = folder();
    let [one, other] = [(); 2].map(|()| SecretKey::generate().public());
    let good = format!(
        r#"
        listen = "[::]:443"
        quic_listen = "[::]:443"
        secret_key_file = "key"
        join = {{ state_dir = "state", addresses = ["gateway.example.com:443"] }}
        [relay]
        url = "https://gateway.example.com"
        ca_file = "cert.pem"
        certificate = {{ from = "files", cert_file = "cert.pem", key_file = "key.pem" }}
        [[agent]]
        key = "{one}"
        hostnames = ["app.example.com"]
        [[agent]]
        key = "{other}"
        hostnames = ["new.example.com"]
        "#
    );
    each_is_refused(
        folder.path(),
        &good,
        &[
            ("\"key\"", "\"nothing\"", "nothing"),
            ("new.example.com", "app.example.com", "given to two keys"),
            ("new.example.com", "New.example.com", "lower case"),
            (
                "gateway.example.com:443",
                "gateway.example.com",
                "in line 5, `join.addresses`: each address needs",
            ),
            ("[::]:443", "443", "in line 2, `listen`: "),
            (
                "[\"gateway.example.com:443\"]",
                "[\n\"gateway.example.com\"]",
                "from line 5 on, `join.addresses`: ",
            ),
            (
                "hostnames = [\"new.example.com\"]",
                "",
                "from line 13 on, `agent`: missing field `hostnames`",
            ),
            (&other.to_string(), "123", "in line 14, `agent.key`: "),
            (
                "cert_file = \"cert.pem\"",
                "cert_file = \"nothing\"",
                "the relay's certificate",
            ),
            ("ca_file = \"cert.pem\"", "ca_file = \"nothing\"", "nothing"),
            ("\"state\"", "\"key\"", "is not a folder"),
            (
                "secret_key_file",
                "transport = { idle_timeout_ms = 9000000000000000000 }\nsecret_key_file",
                "idle_timeout_ms is too long",
            ),
        ],
    );
    // Whoever checks can be another user, and what that one makes would be in the gateway's way.
    let state = folder.path().join("state");
    fs::create_dir(&state).unwrap();
    is_valid(folder.path(), &good);
    assert!(names(&state).is_empty());
}
