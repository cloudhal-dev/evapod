# evapod

**This is a spike. Do not use it.** It exists to answer questions for a design document. It has had no
security review, its configuration and protocol will change without notice, and it has no releases.

The idea: put a web server that runs on your own machine on a public host name, through a gateway that
you run yourself on any server with a public address, without opening a port at home.

```
visitor ── HTTPS ──▶ evapod gateway ◀── dials out (QUIC, or a relay over TCP) ── evapod run ──▶ http://localhost
                     reads only the host name                                    holds the certificate
```

- The gateway forwards the visitor's TLS connection as it is. It has no certificate for your sites and
  does not decrypt the traffic.
- The agent (`evapod run`) holds the certificate and proxies HTTP/1.1, HTTP/2, WebSocket and
  server-sent events to a local origin, by fixed rules.
- `evapod` can also keep a `cloudflared` process running instead. You choose which one; it never switches
  by itself. Only the supervision of that process exists.

What was measured, what failed and what is still open is in
[docs/spike-2026-12.md](docs/spike-2026-12.md). The proposed design is in
[docs/rfcs/0001-evapod.md](docs/rfcs/0001-evapod.md).

## Try it on one machine

```bash
cargo build --release
lab/function.sh          # macOS: builds a setup on loopback with fresh certificates and tests it
cargo test
```

`crates/evapod-core` is the engine, `crates/evapod` the command, and `crates/evapod-lab` with `lab/` the
tools for the measurements.

## Licence

Apache-2.0, see [LICENSE](LICENSE). The main dependencies and their licences are listed in the spike
document.
