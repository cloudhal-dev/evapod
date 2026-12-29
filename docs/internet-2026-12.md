# evapod over the internet, December 2026

Step 2 of the [roadmap](roadmap.md) between a home network and a small cloud server in another country. Gateway: 2
virtual cores, 1 GB of memory, Ubuntu 26.04. Agent and origin: a container on Ubuntu 24.04 at home, behind the home
router, with no port opened. A round trip takes 84 ms. The visitor sits next to the gateway, so everything that it
loads or sends crosses the home line once. Certificates came from our own test authority, not from a real one.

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

## Not measured yet

A certificate from a real authority and a browser: both need a public host name. A line that builds up a queue. The
week is running: once a minute a visitor connects, loads and sends something, until 2027-01-05.
