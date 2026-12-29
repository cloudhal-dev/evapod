# Changes

What somebody who uses evapod notices, newest first. How versions are numbered is in [docs/releasing.md](docs/releasing.md#versions).

## Unreleased

There is no release yet. The first one, 0.1.0, brings:

- `evapod gateway` and `evapod run`: your own way out, on any server with a public address. Only your machine can read what
  visitors send.
- Joining with a code that works once, and taking the right back within a second.
- `evapod status` on both sides, which ends with an error when [something needs a person](docs/service.md#being-told-when-something-is-wrong).
- Certificates from Let's Encrypt that are ordered and renewed by themselves.
- A relay over TCP for networks that block UDP.
- `evapod share`: a local port under a secret link, for a few hours.
- The connector `cloudflare`, with the same rules for your sites, and a guide for [moving](docs/moving.md) between the two.
- [Services](docs/service.md) for Linux and the Mac, and what to keep a copy of.
