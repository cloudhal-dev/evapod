# Changes

What somebody who uses evapod notices, newest first. How versions are numbered is in
[docs/releasing.md](docs/releasing.md#versions). There is no release yet.

## Unreleased

- `evapod run` reads its sites and rules again when it gets `SIGHUP`, without cutting anybody for a changed rule or a renewed certificate file.
  `systemctl reload` works for an agent too. [What needs a
  restart](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#changing-the-configuration). In a terminal `SIGHUP` still ends it.
- `evapod check <file>` says whether the configuration of an agent or a gateway is valid, and changes nothing. The new service files call it, so
  `systemctl reload` fails for a file with a mistake. Restart an agent once with this version before the first reload: `SIGHUP` ends an older one.
- A message about a mistake in a configuration names the place and does not repeat the line, because it also goes into the log and the status.
- An agent that is stopped finishes the requests under way first, for 30 seconds at most, and tells the gateway, which sends new visitors to
  another agent if there is one. [What it waits for](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#stopping-an-agent). So `evapod run`
  can take longer to end; a second Ctrl-C ends it at once. The gateway needs this version too.
- `evapod run`, `share` and `status` end within two seconds of their last word when no DNS server answers. Before, it could take 20.
- A visitor with a slow line who loads much at once over HTTP/2 gets all of it. Before, the agent could cut the end two minutes after the
  origin had sent it.
- `evapod run --keep-trying`, for services: an agent that the gateway does not allow any more goes on asking, at last every five
  minutes, instead of being started again every ten seconds. The message says [how it comes
  back](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#when-the-gateway-does-not-allow-an-agent-any-more).
- A visitor who speaks HTTP/2 without having agreed on it in TLS is refused. Browsers never do that.
- When a gateway does not answer over UDP, `evapod run`, `join` and `status` say what the reasons can be and what to do.
- `evapod status` on a gateway says `way not known` where it said `looking for a way` for good, although the connection worked.
- With the least `waiting_bytes` that there can be, a visitor alone who sends a large upload over HTTP/2 is no longer cut off.
- `quic_listen = "[::]:443"` takes agents over IPv4 and IPv6, as `listen` does for visitors. Before, it took IPv6 only.
- `evapod status`, `evapod gateway agents` and `evapod completions` no longer panic when a pipe closes early.
- `evapod gateway` and `evapod run`: your own way out, on any server with a public address. The gateway forwards encrypted
  connections and cannot read what passes through it. [What it can see, and what somebody who controls it could
  do](https://github.com/cloudhal-dev/evapod/blob/main/README.md#what-the-gateway-can-see).
- Joining with a code that works once, and taking the right back within a second.
- `evapod status` on both sides, which ends with an error when [something needs a
  person](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#being-told-when-something-is-wrong).
- Certificates from Let's Encrypt that are ordered and renewed by themselves.
- A relay over TCP for networks that block UDP.
- `evapod share`: a local port under a secret link, for a few hours.
- The connector `cloudflare`, with the same rules for your sites, and a guide for
  [moving](https://github.com/cloudhal-dev/evapod/blob/main/docs/moving.md) between the two. There, Cloudflare can read what visitors send.
- [Services](https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md) for Linux and the Mac, and what to keep a copy of.
- [One line that installs evapod](https://github.com/cloudhal-dev/evapod/blob/main/docs/releasing.md#installing-with-one-line) after it has checked our signature.
- `evapod` on crates.io. `cargo binstall evapod` fetches the archive of the release and [checks our
  signature](https://github.com/cloudhal-dev/evapod/blob/main/docs/releasing.md#from-cratesio); `cargo install` builds it without one.
- [A container image](https://github.com/cloudhal-dev/evapod/blob/main/docs/container.md) for both processors, without a shell and without root.
