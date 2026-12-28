# Contributing

Thank you for looking. evapod is at an early stage, and its design is written down before it is built. So the best
start is an issue, not a large pull request.

- **A defect:** open an issue with the shortest way to see it. Take out keys, tokens and real host names first.
- **A vulnerability:** never in an issue. See [SECURITY.md](SECURITY.md).
- **An idea:** look at the [roadmap](docs/roadmap.md) and at [RFC 0001](docs/rfcs/0001-evapod.md) first. A change to
  the protocol, the promise, the limits or the list of connectors needs an agreed RFC before code.

## Checks

These run for every pull request on Linux and macOS, and all of them must pass. Only when GitHub has no Mac
for a job, it is enough that somebody ran the tests on one:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check          # licences, advisories and sources; needs cargo-deny
```

## Rules

- **Your own work, under Apache-2.0.** What you send in is under the licence of this repository. No dependency that
  is only under a copyleft licence.
- **A fix comes with a test that fails without it.** The same goes for every limit and every refusal.
- **Never weaken a check to make it pass.** `unsafe` code is forbidden.
- **A claim about speed or memory names the script that measured it** and the machine it ran on.
- **iroh stays behind one module**, `crates/evapod-core/src/transport`. Its version is pinned, and an update is a change
  of its own.
- **Examples use reserved names and addresses**, such as `app.example.com` and `192.0.2.1`.
- Commit messages begin with `feat:`, `fix:`, `docs:`, `test:`, `ci:` or `chore:` and say why.

Be kind and stick to the matter; [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) has the few rules there are.
