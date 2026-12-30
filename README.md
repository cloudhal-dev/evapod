# evapod

[Documents](https://evapod.cloudhal.dev) · [Changes](CHANGELOG.md) · [Security](SECURITY.md)

Put a web server that runs on your own machine on a public host name, without opening a port at home.

> **Status: early. Try it, but do not depend on it yet.** Nobody has reviewed its security from outside, and until 0.1 its
> configuration and protocol can change with every version. The [changes](CHANGELOG.md) name what we know does not work well, and
> the [roadmap](docs/roadmap.md) says what is left before 0.1.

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
| `evapod` | through your own gateway | HTTP/1.1, HTTP/2, WebSocket and server-sent events, also [where UDP is blocked](#networks-that-block-udp); [tested over the internet](docs/internet-2026-12.md) from one home connection |
| `cloudflare` | through Cloudflare, with `cloudflared` as a child process | the same rules; HTTP/1.1, HTTP/2, WebSocket and server-sent events, [tested over the internet](docs/cloudflare-2026-12.md) from one home connection |

evapod never changes from one to the other by itself. If you lose one, whatever the reason, you can move to the
other: you change the connector and the DNS record, and the rules for your sites stay as they are.
[Moving](docs/moving.md) says how.

## Installing

On Linux (64 bits, glibc 2.31 or newer) and on a Mac. It checks our signature before it installs anything:

```bash
curl -fsSL https://github.com/cloudhal-dev/evapod/releases/latest/download/install.sh | sudo sh
```

On a Mac with Homebrew you can take this instead. Homebrew compares the file, but does not look at our signature:

```bash
brew install cloudhal-dev/tap/evapod
```

You need it on the server and on your own machine. [Releasing](docs/releasing.md#installing-with-one-line) says how to install without
`sudo`, what the first line does not protect against, and how to check an archive by hand. There is also a
[container image](docs/container.md), and a package on [crates.io](docs/releasing.md#from-cratesio).

## Setting up a site

We have done this once ourselves over the internet, with a real certificate from Let's Encrypt and a real browser
([results](docs/internet-2026-12.md)). An AI agent has set one up with these pages alone, on a test network. No other person has
tried it yet.

**Before you begin:** everybody can open this site, and there is no login in front of it. The certificate makes the name public, and
strangers' programs come within seconds and ask for files such as `.env`. Do not put a development server there. Your web server sees all
visitors come from `127.0.0.1`, so nothing on it may be open only because somebody comes from the same machine.

**On the server**, a file `gateway.toml`. Its firewall, and the one of its provider, must let in 443 over TCP and UDP, and 80 over TCP:

```toml
listen = "0.0.0.0:443"           # visitors, TCP
quic_listen = "0.0.0.0:443"      # agents, UDP
redirect_listen = "0.0.0.0:80"   # sends http:// to https://
secret_key_file = "gateway.key"

[join]
state_dir = "state"
addresses = ["gateway.example.com:443"]
```

```bash
sudo evapod keygen gateway.key
```

On Linux only root may use ports below 1024, so here it is `sudo`. The [service](docs/service.md) does without:

```bash
sudo evapod gateway gateway.toml
```

In a second terminal, in the same folder, make a code. It works once and for ten minutes:

```bash
sudo evapod gateway invite gateway.toml app.example.com
```

Point `app.example.com` to the server in your DNS. Do not open the name before that: your own network may then
remember for up to half an hour that it does not exist.

**On your machine**, with the code and the address of your web server:

```bash
evapod join <code> http://127.0.0.1:3000 my-agent
```

```bash
evapod run my-agent/agent.toml
```

The new `my-agent/agent.toml` has one rule, which sends everything to your web server. With more of them, a part of the site can come from
another one. A path counts with everything below it, and **the first rule that fits wins**, so the one for everything comes last:

```toml
ingress = [{ path = "/api", origin = "http://127.0.0.1:4000" }, { origin = "http://127.0.0.1:3000" }]
```

Your web server finds the visitor's address in `X-Forwarded-For`; evapod throws away what the visitor wrote there.

Does somebody else have an account on that machine? Write `-` instead of the code, and evapod asks for it.
Others can see the commands that you run.

The agent gets a certificate from [Let's Encrypt](https://letsencrypt.org) and renews it by itself. It makes an
account there, without your name or e-mail address, and accepts [their terms](https://letsencrypt.org/repository/)
for you. It waits until the name leads to it, because failed orders count against limits. If there is a record
and it cannot see for ten minutes that it leads there, it tries all the same, and then once a day.

Ctrl-C stops them, and neither starts again with the machine. [Running for good](docs/service.md) has services for Linux and the Mac, so that your sites come
back when a machine restarts, and says what to keep a copy of. [In containers](docs/container.md) says how it goes with Docker.

Is something wrong? Both sides can tell how they are doing. On your machine this also shows whether the DNS
record points to the gateway, and whether your web server took the last visitors:

```bash
evapod status my-agent/agent.toml
```

It ends with an error when something needs you, so [your machine can ask regularly](docs/service.md#being-told-when-something-is-wrong)
and tell you.

As a service, evapod can [read the rules and the sites again](docs/service.md#changing-the-configuration) while visitors are
connected. `evapod check my-agent/agent.toml` says before that whether there is a mistake in the file.

Visitors can use all of your internet connection, unless you set a limit. In `my-agent/agent.toml`, in
megabits per second:

```toml
[connector.bandwidth]
to_visitors_mbit = 20      # pages and downloads: your upload
from_visitors_mbit = 50    # what visitors upload: your download
```

On the server, `sudo evapod gateway agents gateway.toml` shows who may serve what, and
`sudo evapod gateway revoke gateway.toml app.example.com` takes it back within a second.

### Networks that block UDP

Agents connect over UDP, and some offices and hotels let none out. Then `evapod join` and `evapod status` say that there
is no answer over UDP. They cannot know whether that comes from the network or from the gateway. If agents elsewhere are
connected to it, it is probably the network. For such networks the gateway can carry the same connection over TCP on
port 443. Its own name is enough, so this needs no other DNS record. Add this to `gateway.toml` and start the gateway
again:

```toml
[relay]
url = "https://gateway.example.com"
certificate = { from = "acme", cache_dir = "acme" }
```

The gateway gets and renews the certificate for its own name, in the same way as an agent does, with an account of
its own at Let's Encrypt. `sudo evapod status gateway.toml` shows how that goes. It still has no certificate for your
sites and cannot read what passes.

Codes that you make from now on contain this address, and an agent uses it only when UDP does not get through. An
agent that joined earlier needs one more line under `[connector.gateway]` in its `agent.toml`:

```toml
relay_url = "https://gateway.example.com"
```

Leave this out if you do not trust the owners of the agents: one of them can make the gateway hold up to 128 MB.

## Going through Cloudflare

You need an account at Cloudflare, your domain's DNS there, a tunnel that you created there, and
[`cloudflared`](https://developers.cloudflare.com/tunnel/downloads/) 2026.5.0 or newer on your machine. Put the
tunnel's token into a file and keep others from reading it (`chmod 600 tunnel.token`). Then `agent.toml`:

```toml
[connector]
kind = "cloudflare"
token_file = "tunnel.token"
# binary = "/usr/local/bin/cloudflared"   # if it is not in the PATH
# listen = "127.0.0.1:2001"               # where cloudflared brings the visitors

[[connector.site]]
hostname = "app.example.com"
ingress = [{ origin = "http://127.0.0.1:3000" }]
```

`evapod run agent.toml` starts `cloudflared` and keeps it running; you do not start it yourself. In the settings
of the tunnel, add each site with the service `http://127.0.0.1:2001`, always the same one. `evapod status
agent.toml` shows that address, and for each site whether visitors arrive: evapod asks for the site over the
internet, as a visitor would, and looks whether the question comes back to it. A new name takes about half a
minute; do not open it earlier, because your own network may then remember for a while that it does not exist.
If you put a login page or a bot check of Cloudflare in front of a site, the question stops there, and evapod
says that nobody arrives.

When Cloudflare shows you a command that installs `cloudflared` as a service, do not run it. You need only the long
token at its end. And switch on "Always Use HTTPS" there: otherwise visitors who type `http://` stay on it.

Anybody who can run a program on your machine can also ask at that address and claim to be any visitor. evapod
opens it to nobody else.

evapod has at most 256 requests of one visitor address under way at once, WebSockets included, and answers 503 to
more. If many people reach you from one address, such as an office, raise it with `max_requests_per_address`
under `[connector]`.

If systemd runs evapod, take [our service](docs/service.md) or set `KillMode=mixed`. Otherwise it sends its signal to
`cloudflared` as well, which then drops the requests under way.

## Showing a page for an hour

To show somebody what runs on your machine, without setting up a site. The gateway needs a domain for such
addresses, and a wildcard record in the DNS (`*.share.example.com`) that points to it:

```toml
[join]
share_domain = "share.example.com"
```

The owner of the gateway makes a code, once for each person who shares:

```bash
sudo evapod gateway invite gateway.toml --share
```

With it you get an address. The next time, `evapod share 3000` is enough, and the address is the same:

```bash
evapod share 3000 --code <code>
```

It prints a link and shows the page until you press Ctrl-C, but for 8 hours at most (`--hours` changes that). **The
page opens only with the whole link.** Whoever opens it gets a cookie, and the page works from then on; the address that
the browser shows afterwards is not enough. evapod answers everybody else itself, and your web server never hears of
them. The next time the link is a new one, and the old one opens nothing.

Three things to know:

- **Whoever has the link can use everything your server offers,** not only look at one page. For a development server
  that may include its source files and its tools for finding errors.
- The link is in the chat or mail in which you send it, and programs there may open it to check it. It says nothing
  about who somebody is.
- Whoever shares under the same domain can throw your visitors out, but not come in. Give codes to people you trust.

The address alone is no secret: every certificate is published together with the name in it. When we tried it without a
link, a stranger's program came [one second after the address appeared](docs/internet-2026-12.md#showing-a-page-for-an-hour)
and asked for `.env`, `.git`, SSH keys and database dumps.

Some things need a visitor without a cookie: calls from other services (webhooks), a `POST` from another site after
signing in there, the page in a frame of another site, a web app's manifest. For these, `evapod share 3000 --public` leaves
the link away and lets everybody in. Then share nothing that strangers must not see. Service workers do not work in either
case, because one would stay in the browser and answer for whatever you share later. With `curl`, the link works like this:
`curl -L -b "" <link>`.

Some development servers refuse a name they do not know; there it has to be added to their settings.

## What the gateway can see

> The gateway forwards encrypted connections. It has no certificate for your site, and it cannot read what
> passes through it. It does see who connects, to which name, when and how much.
>
> Whoever takes control of the gateway or of the DNS could obtain a certificate of their own and answer in
> your place. A CAA record that names your ACME account prevents that for the gateway, at every authority that
> honours `accounturi`. Nothing prevents it for the DNS, because whoever controls it can change the record.

`evapod status` shows that record as soon as the agent has an account. Add it to your DNS, and keep the folder
`acme` next to `agent.toml`: with a new account you need a new record.

Then ask for the record as an authority would. The answer must be this one record and no other. Some DNS providers
add their own, and one that allows `letsencrypt.org` without your account undoes the protection:

```bash
dig +short CAA app.example.com
```

The connection between agent and gateway always uses a post-quantum key exchange (X25519MLKEM768), and so does
every visitor whose browser can. What somebody records today stays unreadable for a later quantum computer. Keys
and certificates, which prove who somebody is, are [not post-quantum yet](docs/rfcs/0001-evapod.md#13-post-quantum-cryptography).

This is about the `evapod` connector only. With `cloudflare`, visitors' TLS ends at Cloudflare, which can read
and change everything that passes.

## Help on the command line

`evapod help` shows all commands, and every one of them has its own `--help`. `evapod completions zsh` prints a
script with which your shell completes them; bash, fish and others work too.

You can pipe `evapod status`, `evapod gateway agents` and `evapod completions` to a command that stops reading
early, such as `head -1`. Closing the pipe causes no error.

## Build and test

You need Rust 1.91 or newer.

```bash
cargo build --release
cargo test --workspace
```

`lab/function.sh` builds a whole setup on loopback, with fresh certificates, and tries it. `lab/commands.sh` runs it and
two more that type the commands of a person. Some scripts in `lab/` need macOS, and say so.

| Folder | What it is |
|---|---|
| `crates/evapod-core` | the engine: gateway, agent, rules, connectors |
| `crates/evapod` | the command |
| [`release/`](docs/releasing.md) | how a release is built, signed and checked |
| `crates/evapod-lab`, `lab/` | test server, load client and measurements; never shipped |
| [`docs/rfcs`](docs/rfcs/README.md), [`docs/adr`](docs/adr/README.md) | the design, and smaller decisions |
| `site/` | makes [evapod.cloudhal.dev](https://evapod.cloudhal.dev) from the documents |
| [`docs/spike-2026-12.md`](docs/spike-2026-12.md) | what was measured, and what failed |
| [`docs/security-review-2026-12.md`](docs/security-review-2026-12.md) | what we found when we attacked it ourselves |

## Taking part

[CONTRIBUTING.md](CONTRIBUTING.md) says how. Report a vulnerability in private, as
[SECURITY.md](SECURITY.md) describes, never in an issue.

## Licence

Apache-2.0, see [LICENSE](LICENSE). evapod does not belong to Cloudflare, Let's Encrypt or the makers of iroh, and none of them is involved in it.
