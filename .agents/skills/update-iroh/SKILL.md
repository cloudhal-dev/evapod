---
name: update-iroh
description: Moves evapod to another version of iroh, iroh-relay and noq, which are pinned. Use it for a Dependabot pull request about them or for an advisory of iroh or noq.
---

# Another version of iroh

`iroh`, `iroh-relay` and `noq-proto` are pinned in `Cargo.toml` and move together. `noq-proto` must be the version that iroh uses:
`cargo tree -i noq-proto` shows one version and not two.

1. Read the changes between the two versions in iroh's and noq's repositories: the changelog, and the commits about relay, keys, TLS and
   limits. Run `scripts/advisories.sh`.
2. Change the versions, then `cargo update -p iroh -p iroh-relay -p noq-proto`. Look at what else moved in `Cargo.lock`, and keep it small.
3. Fix `crates/evapod-core/src/transport` only. If something else has to change, the border has a hole: say so.
4. Read the comments there that explain why a default was changed, and check that each reason still holds. Look for new defaults:
   does it now contact hosts of its own, map ports or send metrics? `lab/hosts.sh` looks at that, on a Mac.
5. All tests, then `lab/measure.sh` before and after, and on a Mac `lab/recovery.sh` and `lab/function.sh`, also with `refused` and
   `dropped`.
6. An older agent must still reach a newer gateway. Try both ways round with the last release.
7. The pull request contains nothing else. For a high or critical advisory, a release follows within 72 hours (RFC 0001,
   section 10).
