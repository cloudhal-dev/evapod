# evapod, for agents

evapod puts a web server on somebody's own machine on a public host name: `evapod gateway` runs on a public server,
`evapod run` next to the web server. People depend on it with their data, so a wrong claim is as bad as a wrong line of code.
These rules hold for people as well; [CONTRIBUTING.md](CONTRIBUTING.md) says how work comes about.

## Commands

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p evapod-core --lib acme::                # one module
cargo test -p evapod-core --test end_to_end <name>    # one test through a real gateway and agent
cargo deny check                                      # licences, advisories, sources
(cd site && npm ci --ignore-scripts && npm test && npm run build)   # the site, after a change to a document
```

A release build needs 8 minutes and several GB of memory on a small laptop. Use `CARGO_BUILD_JOBS=2` there, one heavy job at a
time. `cargo build --profile quick` is faster, but never measure with it.

## Where things are

| | |
|---|---|
| `crates/evapod-core` | the engine. `gateway.rs` is the public side, `agent.rs` and `proxy.rs` the private one, `cloudflared/` the second connector |
| `crates/evapod-core/src/transport` | the only place that may name iroh or noq; `tests/boundary.rs` checks it |
| `crates/evapod-core/src/files.rs` | writes everything that must survive a power cut. Do not write keys or rights in another way |
| `crates/evapod` | the command: arguments, `status`, `share`, `verify` |
| `crates/evapod-lab`, `lab/` | tools and scripts that try and measure evapod on one machine |
| `docs/rfcs/` | what was decided and why. RFC 0001 has the promise, the limits and what is left out on purpose |
| `docs/adr/` | smaller decisions, one page each. Its README says when it is an ADR and when an RFC |
| `site/` | makes [evapod.cloudhal.dev](https://evapod.cloudhal.dev) from these documents. A new file in `docs/` appears there by itself |
| `docs/roadmap.md` | the order until 0.1. Single pieces of work are [issues](https://github.com/cloudhal-dev/evapod/issues) |

## Always

- Start from an issue that says when the work is done. Small corrections of words need none.
- A fix brings a test that fails without it. See it fail once, by taking the fix away for a moment.
- Every limit and every refusal has a test.
- Say what was not tried. A number names the script and the kind of machine that gave it.
- A decision that somebody would ask about again in a year gets an ADR in the same pull request.
- Change the documents in the same pull request, and add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) when somebody who
  uses evapod notices the change.
- Let somebody who did not write it attack a change to keys, rights, certificates, request parsing or limits
  (skill `hostile-review`).
- Examples use reserved names and addresses: `app.example.com`, `app.test`, `192.0.2.1`.

## Ask a maintainer first

- A change to the protocol, the promise, the limits, or the connectors. It needs an RFC that was accepted.
- A new dependency, or another version of iroh or noq (skill `update-iroh`).
- Taking away or renaming a command, an option or a field of a configuration file.
- Workflows, `release/`, `deny.toml`, and settings of the repository.
- Anything outside of the repository: servers, DNS, accounts, tags, releases, packages.

## Never

- `unsafe` code, or a check that is made weaker so that something passes.
- A longer wait or a repeated try to hide a test that sometimes fails. Find the cause.
- Secrets, keys, tokens, real host names or addresses, names or e-mail addresses of people. The repository is public: look
  through the whole diff before each push.
- A signature with the release key. Only a person makes one.
- Comparisons that name a competing product. `cloudflared` may be named where it is the engine.
- A security defect in a public issue. [SECURITY.md](SECURITY.md) has the private way.

## Style

- Plain, short sentences in English, in code comments and documents too. Comments say why and not what.
- Error messages tell a person what to do next. Text that comes from the other side goes through `status::plain` before it
  reaches a terminal.
- Test names are sentences: `a_visitor_that_stops_reading_is_cut_off`.
- Commits and titles of pull requests begin with `feat:`, `fix:`, `docs:`, `test:`, `ci:` or `chore:`, and the text says why.
- Unknown fields in configuration files are errors. A new path in a configuration goes into `Paths` in `config.rs`.

## Skills

Procedures that come up again are in `.agents/skills`, one folder each. `.claude/skills` points to the same ones.
