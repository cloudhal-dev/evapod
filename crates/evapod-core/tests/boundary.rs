//! RFC 0001, section 2: only the transport module may name iroh, so that it can be replaced.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// The crates of iroh, with noq, its QUIC library.
const FOREIGN: &[&str] = &["iroh", "noq"];
const TRANSPORT: &str = "crates/evapod-core/src/transport";
/// It has to name the crates that the transport module uses.
const MANIFEST: &str = "crates/evapod-core/Cargo.toml";
const THIS_FILE: &str = "crates/evapod-core/tests/boundary.rs";

fn files(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else if path
            .extension()
            .is_some_and(|end| end == "rs" || end == "toml")
        {
            found.push(path);
        }
    }
}

#[test]
fn only_the_transport_module_names_iroh() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut all = Vec::new();
    files(&repository.join("crates"), &mut all);
    let (mut inside, mut outside) = (0, Vec::new());
    for path in all {
        let name = path.strip_prefix(&repository).unwrap();
        if name == Path::new(MANIFEST) || name == Path::new(THIS_FILE) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for (number, line) in text.lines().enumerate() {
            if !FOREIGN.iter().any(|word| line.contains(word)) {
                continue;
            }
            if name.starts_with(TRANSPORT) {
                inside += 1;
            } else {
                outside.push(format!("{}:{}: {line}", name.display(), number + 1));
            }
        }
    }
    assert!(inside > 0, "the check looks in the wrong place");
    assert!(outside.is_empty(), "{}", outside.join("\n"));
}
