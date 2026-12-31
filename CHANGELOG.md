# Changes

What somebody who uses evapod notices, newest first. How versions are numbered is in
[docs/releasing.md](docs/releasing.md#versions).

## Unreleased

- **An address without a port is an error now**, under `join.addresses` of a gateway and `addresses` of an agent. Before, `evapod check` said
  nothing, and only a line in the log of the agent did. If `evapod check` names one, add the port, such as `gateway.example.com:443`.
- A mistake in a configuration is reported with its line and the name of the field.
- `evapod gateway invite` says what is wrong with a name. It takes no address such as `https://app.example.com/` any more, for which it made a code that
  nobody could use.
- `evapod gateway revoke` takes the right of an agent that joined also while `gateway.toml` has a mistake in it.
- `evapod status` shows how evapod is doing also while its file has a mistake.
- A gateway or an agent whose disk is slow or does not answer goes on serving. Before, one agent that joined, or one certificate that was written, could stop
  connections of others until the disk was done.
- `evapod join` and `evapod share` keep the new folder when the gateway's answer did not come, and say how to go on. Before, they removed the
  key, although the gateway may have let the agent in already.
- An agent that is told to stop while the gateway takes its key's rights away ends without an error.
- An agent or a gateway that stops waits 5 seconds at most until the other side has confirmed the end. Before, it could take up to a minute on a
  slow line, or when the network was gone.
- A log that goes to a file has no codes for colours. `EVAPOD_LOG` is as before, and `NO_COLOR` turns them off in a terminal.

## 0.0.1 (2026-12-30)

The first release. **It is for trying evapod, not for a site that somebody depends on.** We have attacked it ourselves
([what we found](https://github.com/cloudhal-dev/evapod/blob/main/docs/security-review-2026-12.md)), but nobody from outside has reviewed it. Until 0.1, commands,
configuration files and the protocol between agent and gateway can change with every version. This page will then say first what you have to do.

[Install it](https://github.com/cloudhal-dev/evapod/blob/main/README.md#installing) on Linux or a Mac, then [set up a site](https://github.com/cloudhal-dev/evapod/blob/main/README.md#setting-up-a-site).

**What it does**

- `evapod gateway` and `evapod run`: your own way out, on any server with a public address. The gateway forwards encrypted
  connections and cannot read what passes through it. [What it can see, and what somebody who controls it could
  do](https://github.com/cloudhal-dev/evapod/blob/main/README.md#what-the-gateway-can-see).
- The connector `cloudflare`, with the same rules for your sites, and a guide for [moving](https://github.com/cloudhal-dev/evapod/blob/main/docs/moving.md) between the two.
  There, Cloudflare can read what visitors send. It needs `cloudflared`.
- An agent joins with a code that works once, and you can take its right back within a second.
- Certificates from Let's Encrypt that are ordered and renewed by themselves.
- A relay over TCP for networks that block UDP.
- `evapod status` on both sides, which ends with an error when [something needs a
  person](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#being-told-when-something-is-wrong).
- [Services](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md) for Linux and the Mac. An agent [reads its sites and rules
  again](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#changing-the-configuration) without a restart, and [finishes what is under
  way](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#stopping-an-agent) when it is stopped. `evapod check` looks for mistakes in a configuration first.
- `evapod share`: a local port under a secret link, for a few hours.
- [A container image](https://github.com/cloudhal-dev/evapod/blob/main/docs/container.md) for both processors, without a shell and without root. It also holds
  packages of Debian 13 under their own licences; [where their source is](https://github.com/cloudhal-dev/evapod/blob/main/release/IMAGE-SOURCES).

**What we know does not work well**

- With a `[relay]`, a download can stall while two agents with the same key are connected ([77](https://github.com/cloudhal-dev/evapod/issues/77)). To update an agent, restart
  its service, and do not start the new one next to the old one.
- An agent that reaches the gateway in two ways can rarely lose one of its four connections for ten seconds ([79](https://github.com/cloudhal-dev/evapod/issues/79)). A visitor on that
  connection is cut; the agent connects again by itself.
- A gateway on a Mac does not always tell a visitor at once that it was cut off ([80](https://github.com/cloudhal-dev/evapod/issues/80)). Run the gateway on Linux.
- 16 addresses that keep their connections open can take all the places a gateway has for visitors ([57](https://github.com/cloudhal-dev/evapod/issues/57)).
- When a gateway is killed or loses its power, its agents need about 11 seconds to notice ([53](https://github.com/cloudhal-dev/evapod/issues/53)).
- Not tried or not finished: visitors over IPv6 from the internet, and [a week without a pause](https://github.com/cloudhal-dev/evapod/issues/42).
- `evapod status` on a gateway sometimes says `way not known` about a connection that works ([70](https://github.com/cloudhal-dev/evapod/issues/70)).
- Apple has not checked the programs for macOS. What a browser downloads does not start there; what `install.sh` fetches does.
