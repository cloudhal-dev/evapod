# Through Cloudflare, December 2026

The `cloudflare` connector on 2026-12-29: `cloudflared` 2026.12.2 on a Mac at a home connection, with a new tunnel
and a name made for this test. The visitor was the load client of `lab/`, on the same Mac, so everything crossed
the home connection twice.

| What | Result |
|---|---|
| Starting | four connections to Cloudflare within 4 seconds, all with X25519MLKEM768 |
| Downloads of 20 MB (HTTP/2) and 5 MB (HTTP/1.1), uploads of 10 and 5 MB | complete, the checksums are right |
| Speed | 0.5 to 0.7 MB/s in both directions. The connection's upload alone, measured in the same minutes, was 0.52 and 0.65 MB/s, so this says nothing about evapod |
| Server-sent events | each arrives on its own, 68 ms after it was sent (median) |
| WebSocket | 137 ms there and back (median) |
| 50 requests at once that take 200 ms each | all finished after 0.5 s |
| A visitor claims another address in `X-Forwarded-For` | the web server sees only the real one |
| A name that is not in the tunnel's list | `evapod status` says so |
| A token with a wrong secret | `evapod status` says "Unauthorized: Invalid tunnel secret" |
| `cloudflared` is killed | the site answers again after 6 seconds |
| evapod is stopped during a request | the request is finished first, and no process is left |

## What only this test showed

evapod asked the DNS for the name before anybody had added it to the tunnel. The answer was that there is no such
name, and the resolver at home remembered that: Cloudflare allows half an hour. The site worked, but not for the
person who had just set it up. Now evapod reads the list of names from the running `cloudflared` first, and asks
for a name only 30 seconds after it appeared there.

Cloudflare also answers on `http://` and passes such visitors on, unless "Always Use HTTPS" is switched on there.

## Not tested

A browser, a second machine as the visitor, a connection that is faster than this one, many visitors for a long
time, and what happens when Cloudflare itself is in trouble.
