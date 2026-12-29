# Roadmap

The steps come from [RFC 0001](rfcs/0001-evapod.md), "Order of work". A step is done when its condition holds,
not on a date. There is no release before all of them are done.

| Step | Done when | State |
|---|---|---|
| 1. Transport behind our own types, several connections, limits in total | the tests pass, and only one module names iroh | done |
| 2. Linux, on a real server | function, speed, packet loss and a week's memory are measured between a home network and a small server, with a real browser | works on Linux ([results](linux-2026-12.md)) and from a home network over the internet ([results](internet-2026-12.md)); the week is left |
| 3. Joining, revoking, reload, status, the agent's limit on bandwidth | a person can set up a site from the README alone, in ten minutes | all five work; somebody still has to try the README alone |
| 4. Certificates from a real authority | issued and renewed in its staging environment; the CAA record tested | done, and a real one issued as well ([results](internet-2026-12.md)) |
| 5. `evapod share`, and the redirect on port 80 | a local port can be shown to somebody for an hour | both work over the internet ([results](internet-2026-12.md)); a shared page should ask for more than its address |
| 6. The `cloudflare` connector | tested with the real `cloudflared` | done ([results](cloudflare-2026-12.md)) |
| 7. Security review by somebody who did not write it, signed releases | no open finding of high or critical severity | our own review is done ([results](security-review-2026-12.md)); somebody else's is left. Releases can be [built, signed and checked](releasing.md) |
| 8. First public release, 0.1 | steps 1 to 7 | |

[What the two engines can do](engines.md) compares both area by area and ends with what is left before 0.1.

Not in 0.1: Windows, HTTP/3 for visitors, raw TCP or UDP, wildcard certificates, more than one gateway for a name.
The RFC says why.
