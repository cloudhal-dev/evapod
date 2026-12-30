# Contributing

Thank you for looking. evapod is at an early stage, and its design is written down before it is built. So the best
start is an issue, not a large pull request.

- **A defect:** open an issue with the shortest way to see it. Take out keys, tokens and real host names first.
- **A vulnerability:** never in an issue. See [SECURITY.md](SECURITY.md).
- **An idea:** look at the [roadmap](docs/roadmap.md) and at [RFC 0001](docs/rfcs/0001-evapod.md) first. A change to
  the protocol, the promise, the limits or the list of connectors needs an agreed RFC before code. Other lasting decisions get
  an [ADR](docs/adr/README.md).

## How work comes about

1. **An issue** says what is wrong or missing, and under "Done when" how anybody can see that it is done.
2. **A maintainer adds the label `ready`** when it is clear what to do. With `decision` something still has to be decided. New ones have
   `triage`.
3. **A pull request** names the issue (`Fixes #12`) and does that and nothing else. Only small corrections need no issue. One
   without an agreed issue may be closed, however good it is: that is about our time, not about you.
4. **The checks pass**, and for keys, rights, certificates, request parsing and limits somebody who did not write it has tried to break it.
5. A maintainer merges it, with a merge commit, when the branch is up to date with `main` and every conversation is resolved.

The milestone `0.1` holds what is left before 0.1. An issue that takes more than a few days becomes several.

## Working with AI

Much of evapod is written with agents, and you may use them too. [AGENTS.md](AGENTS.md) has the rules for them, and
[`.agents/skills`](.agents/skills) the procedures. Two things stay with you:

- **You answer for what you send in.** You have read it, you can say why each part is there, and what it says about tests has
  happened.
- **Keep the text short.** Issues and answers have the length that a person would write.

## Checks

These run for every pull request. On Linux all of them must pass. The Macs are not required, because GitHub often has none
for a job; look at why one is red, and run the tests on a Mac yourself when the change could behave differently there:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check          # licences, advisories and sources; needs cargo-deny
lab/commands.sh           # the commands as a person types them; the file says how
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
- What somebody who uses evapod notices gets a line in [CHANGELOG.md](CHANGELOG.md).
- Commit messages begin with `feat:`, `fix:`, `docs:`, `test:`, `ci:` or `chore:` and say why.

Be kind and stick to the matter; [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) has the few rules there are.
