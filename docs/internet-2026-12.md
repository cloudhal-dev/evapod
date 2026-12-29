# evapod over the internet, December 2026

Step 2 of the [roadmap](roadmap.md) between a home network and a small cloud server in another country. Gateway: 2
virtual cores, 1 GB of memory, Ubuntu 26.04. Agent and origin: a container on Ubuntu 24.04 at home, behind the home
router, with no port opened. A round trip takes 84 ms. The visitor sits next to the gateway, so everything that it
loads or sends crosses the home line once. For the measurements the certificates came from our own test authority.

One evening, one line, one server. Another line can behave differently.

## Does it work?

Yes. The agent connected on the first try, over UDP, 0.3 seconds after its start.

| | Over UDP | UDP dropped on the agent's side, over the relay |
|---|---|---|
| Downloads and uploads with checksums | right, HTTP/1.1 and HTTP/2 | right, HTTP/2 |
| Server-sent events | each arrives on its own | the same |
| WebSocket, there and back | 84 ms | 85 ms |
| Answer on a kept connection, p50 | 85 ms | 86 ms |
| Answer on a new connection, p50 | 175 ms | 176 ms |

An answer takes one round trip, and a new connection two: the tunnel adds next to nothing to the distance.

**When the gateway restarts,** a new visitor has an answer after 0.63 seconds (three times out of three).

## Speed

One visitor, in turns with the same transfer over plain TCP and TLS without a tunnel, on the same line. In MB/s:

| | Tunnel | Without a tunnel |
|---|---|---|
| Into the house (a visitor uploads), 20 MB | 12.4, 12.5, 12.5 | 11.8, 7.7, 7.3 |
| Out of the house (a visitor downloads), 4 MB | 0.3, 0.3, 0.4 | 0.3, 0.3, 0.4 |

What leaves the house is slow with and without evapod, because packets get lost on the way: plain TCP sent 7% of its
bytes again. Eight TCP uploads at once reached 7.8 Mbit/s together, one alone 3.6.

## Cubic or BBR?

BBR minds lost packets less. A visitor's download out of the house for 14 seconds, in Mbit/s:

| Cubic (default) | BBR |
|---|---|
| 3.7, 2.5, 2.7, 2.2 | 5.2, 4.8, 6.8, 4.7 |

What that means for others in the house:

- **Waiting:** nothing changed. A small request beside the download took 84 to 85 ms at the median and 87 at most: with
  Cubic, with BBR, beside a plain TCP upload and on the idle line. This line never built up a queue. One that does
  would show more, and we have not had one yet.
- **Speed of another upload:** unclear. 3 MB over plain TCP ran at 2.8, 8.3 and 3.4 Mbit/s alone, at 2.9, 1.9 and 2.3
  beside Cubic, and at 1.2, 5.5 and 1.4 beside BBR. Two of three were slower beside BBR, but alone they differ
  by a factor of three as well.

**So Cubic stays the default.** If your visitors' downloads are slow although your line could carry more, try BBR in
`agent.toml`:

```toml
[connector.transport]
congestion = "bbr"
```

The limit on bandwidth holds on a real line too: with `to_visitors_mbit = 2`, 2.0 Mbit/s left the house.

## A real certificate

With a public host name, set up as the README says: invite, join, run. All of it with Let's Encrypt.

| | |
|---|---|
| Staging: account and first certificate | 9 seconds after the agent had connected |
| Staging: renewal | a certificate near its end was replaced after 9 seconds; 166 new connections meanwhile, none failed |
| Production: the certificate | came at the first order, valid for 90 days; macOS and Chrome accept it |
| After a restart of the agent | the same certificate, no new order |
| `http://` | answered with a redirect to `https://` |

For the renewal we did not wait two months. The agent got a certificate of our own that was about to end in place of
the one it had, and noticed by itself that it was due.

**In Chrome** the test page came over HTTP/2. 40 requests at once, a download, an upload, server-sent events and a
WebSocket worked. The page was open for minutes and is off again.

**What went wrong:** we had asked for the name once before its DNS record existed. The home router then remembered
for minutes that there is no such name, and the browser found nothing although the site was up. The README now says
so.

## Does the CAA record protect?

Yes, at Let's Encrypt. In the staging environment, with one agent and one account that had never got a certificate
for the name:

| The record names | What the authority did |
|---|---|
| another account | refused: "CAA record for ... prevents issuance" |
| this account, one minute later | issued |

Only the record was different. The agent showed the refusal in `evapod status`, and got the certificate by itself
at its next try.

**Look at what your DNS provider really answers.** Cloudflare says that, depending on the settings for its own
certificates, it answers with [more CAA records](https://developers.cloudflare.com/ssl/edge-certificates/caa-records/)
than its dashboard shows. One that names `letsencrypt.org` without an account would undo the protection. For our
name, which does not go through Cloudflare, it announced that and then added none.

## The relay with a certificate of its own

The gateway got it by itself, for its own host name and with three lines in `gateway.toml`: 8 seconds after its start
in the staging environment of Let's Encrypt, and 7 seconds with the real one. A Mac trusts the certificate without
any setting.

Then the agent's side dropped every UDP packet except questions to the DNS, as a strict office network would:

| | Only TCP on port 443 |
|---|---|
| `evapod join` with a code | 0.8 seconds |
| Connections | four, all over the relay, all post-quantum |
| Download of 10 MB, upload of 2 MB, with checksums | right |
| Server-sent events, WebSocket, 100 requests at once | right |
| Answer on a kept connection, p50 | 85 ms, as over UDP |
| Answer on a new connection, p50 | 178 ms, and 175 over UDP |
| The gateway restarts | a visitor has an answer after 0.9 seconds, and no new certificate is ordered |

## Showing a page for an hour

`evapod share` on a Mac in the same home network, with one wildcard record in the DNS and nothing to set up besides
the code:

| | |
|---|---|
| From the command to the address, the first time | 9.4 seconds, and 11.2 in the staging environment; most of it is the certificate |
| The second time | 0.6 seconds, with the same address and no new order |
| In Chrome | no warning, HTTP/2, a page with 20 files of 200 KB, all right |
| After Ctrl-C | the address answers no more |
| After `evapod gateway revoke` | the sharing ends, and the command says why |

**Strangers came at once.** The address appeared at 20:45:09. At 20:45:10 somebody's program asked for `/.env`,
`/.git/HEAD`, `/.ssh/id_rsa`, `/terraform.tfstate`, `/backup.sql` and more, 25 such files in all. It must have read
the name in the public list of new certificates. Ours was a test page without any of these files. A project folder
behind `python3 -m http.server` would have handed them over.

So the warning that the address is not a secret was too weak, and since the same day a visitor needs
[a link with a key](rfcs/0001-evapod.md#12-a-page-for-an-hour). The same test with it, under a new name:

| | |
|---|---|
| Visitors' connections in two and a half minutes | 70, ours included |
| Requests without the key that reached the web server | **0** |
| In Chrome, the address alone | 403, with a sentence that says why |
| In Chrome, the link | the page at `/`, with 20 files of 200 KB, all right. The key is not in the address bar |

Two reviewers who had not written it then tried to break it on one machine, one with more than a hundred kinds of
requests and a real browser. No request without the key got through. They found four other things, and all are changed: another page under
the same domain could act with a visitor's cookie, a service worker outlived the sharing, the key could get to the web
server in a `Referer` when somebody mistyped the link, and a forgotten sharing never ended.

## Not measured yet

A line that builds up a queue. The week is running: once a minute a visitor connects, loads and sends something, until 2027-01-05.
