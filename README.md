# evapod

Put a web server that runs on your own machine on a public host name, without opening a port at home.

> **Status: early development. Do not use it yet.** There is no release, nobody has reviewed its security from
> outside, and its configuration and protocol change without notice. Where the work stands is in the
> [roadmap](docs/roadmap.md).

```
visitor ── HTTPS ──▶ evapod gateway ◀── dials out (QUIC, or a relay over TCP) ── evapod run ──▶ http://localhost
                     a server of yours                                          your machine
                     reads only the host name                                   holds the certificate
```

You run the gateway yourself, on any server with a public address. evapod needs no account anywhere and no
service run by its authors.

## Two ways out, and you choose

| Connector | How visitors reach you | What works today |
|---|---|---|
| `evapod` | through your own gateway | HTTP/1.1, HTTP/2, WebSocket and server-sent events, also where UDP is blocked; tested on one machine only |
| `cloudflare` | through Cloudflare, with `cloudflared` as a child process | only keeping that process running |

evapod never changes from one to the other by itself. If you lose one, whatever the reason, you can move to the
other: you change the connector and the DNS record, and the rules for your sites are meant to stay as they are.

## Setting up a site

This works today, but with certificates from a test directory that browsers do not trust. Real ones come with
step 4 of the roadmap.

**On the server**, a file `gateway.toml`:

```toml
listen = "0.0.0.0:443"        # visitors, TCP
quic_listen = "0.0.0.0:443"   # agents, UDP
secret_key_file = "gateway.key"

[join]
state_dir = "state"
addresses = ["gateway.example.com:443"]
```

```bash
evapod keygen gateway.key
```

```bash
evapod gateway gateway.toml
```

In a second terminal, as the same user, make a code. It works once and for ten minutes:

```bash
evapod gateway invite gateway.toml app.example.com
```

Point `app.example.com` to the server in your DNS.

**On your machine**, with the code and the address of your web server:

```bash
evapod join <code> http://127.0.0.1:3000 my-agent
```

```bash
evapod run my-agent/agent.toml
```

Is something wrong? Both sides can tell how they are doing. On your machine this also shows whether the DNS
record points to the gateway:

```bash
evapod status my-agent/agent.toml
```

Visitors can use all of your internet connection, unless you set a limit. In `my-agent/agent.toml`, in
megabits per second:

```toml
[connector.bandwidth]
to_visitors_mbit = 20      # pages and downloads: your upload
from_visitors_mbit = 50    # what visitors upload: your download
```

`evapod gateway agents gateway.toml` shows who may serve what, and
`evapod gateway revoke gateway.toml app.example.com` takes it back within a second.

## What the gateway can see

> The gateway forwards encrypted connections. It has no certificate for your site, and it cannot read what
> passes through it. It does see who connects, to which name, when and how much.
>
> Whoever takes control of the gateway or of the DNS could obtain a certificate of their own and answer in
> your place. A CAA record that names your ACME account prevents that at every authority that honours
> `accounturi`.

The connection between agent and gateway always uses a post-quantum key exchange (X25519MLKEM768), and so does
every visitor whose browser can. What somebody records today stays unreadable for a later quantum computer. Keys
and certificates, which prove who somebody is, are [not post-quantum yet](docs/rfcs/0001-evapod.md#13-post-quantum-cryptography).

This is about the `evapod` connector only. With `cloudflare`, visitors' TLS ends at Cloudflare, which can read
and change everything that passes.

## Build and test

You need Rust 1.91 or newer.

```bash
cargo build --release
cargo test --workspace
```

`lab/function.sh` builds a whole setup on loopback, with fresh certificates, and tries it. The scripts in `lab/`
need macOS.

| Folder | What it is |
|---|---|
| `crates/evapod-core` | the engine: gateway, agent, rules, connectors |
| `crates/evapod` | the command |
| `crates/evapod-lab`, `lab/` | test server, load client and measurements; never shipped |
| [`docs/rfcs`](docs/rfcs/0001-evapod.md) | the design |
| [`docs/spike-2026-12.md`](docs/spike-2026-12.md) | what was measured, and what failed |

## Taking part

[CONTRIBUTING.md](CONTRIBUTING.md) says how. Report a vulnerability in private, as
[SECURITY.md](SECURITY.md) describes, never in an issue.

## Licence

Apache-2.0, see [LICENSE](LICENSE).
