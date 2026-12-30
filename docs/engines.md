# What the two engines can do

evapod can use two engines, and a person picks one: `evapod`, its own gateway on a server of yours, and `cloudflare`, which runs
`cloudflared`. This page says what each of them does today, so that nobody finds out on the day of a move. It was
written on 2026-12-29 from the source of evapod and of `cloudflared` 2026.12.2, from Cloudflare's documents, and from our
measurements. Each statement was checked by somebody who had not written it. What happens inside Cloudflare's
network is known from its documents only.

## Identity and keys

| | `evapod` | `cloudflare` |
|---|---|---|
| Who an agent is | a key pair made on its own machine; the gateway knows only the public half | a token that holds a secret shared with Cloudflare |
| How a new machine gets in | a code that works once, for ten minutes | the token itself, which does not run out |
| What a stolen one can do | serve the names of this one key; `evapod status` shows that a key is connected twice | serve all names of this tunnel |
| Taking it back | `evapod gateway revoke`, at once | a new token at Cloudflare, and ending the old connections there |
| Changing it without a pause | **not yet**: a name belongs to one key, so there is a short interruption | an old and a new connector can overlap |
| Who can read what visitors send | only your machine | your machine and Cloudflare |

`evapod gateway revoke` ends the agent's key, but not a certificate that was on a stolen machine: that one is valid until it
runs out. [Section 5 of the RFC](rfcs/0001-evapod.md) says how a CAA record helps.

## When something fails

| | `evapod` | `cloudflare` |
|---|---|---|
| Connections of one agent | 4, at most 16, all to one gateway | 4, to different servers of Cloudflare |
| A second machine for the same names | stands by: the agent that started last serves alone | up to 25 that all serve |
| The server in the middle fails | **your sites are down until it is back** | other servers take over |
| Cloudflare fails | your sites are not affected, unless your DNS is there | your sites are down |
| Stopping an agent | [lets the requests under way finish](service.md#stopping-an-agent), for up to 30 seconds | lets them finish for up to 30 seconds |
| UDP is blocked | needs `[relay]` at the gateway, then TCP on port 443 | changes to TCP on port 7844 by itself |

A second agent of evapod that stands by, with the same key on one machine and without a relay (`lab/standby.sh`, a new visitor every 20 ms):

| What happens to the agent that serves | New visitors wait |
|---|---|
| it is stopped (`SIGTERM`) | not at all |
| a newer one is started first, and then it is stopped, as for an update | not at all |
| it is killed | 11.1 seconds |
| its network goes silent | 12.0 seconds |

So this is good for updates, but only when the gateway has no `[relay]`: with one, [downloads from the older agent can stop
moving](service.md#stopping-an-agent). After a crash the gateway takes ten seconds to notice, and sends visitors to the dead agent until
then. Two agents with one key on two machines were not tried over a real network, and over the relay only the last one that
connected gets anything. Each also needs a certificate, and only the one that serves can order it.

## Running it

| | `evapod` | `cloudflare` |
|---|---|---|
| Changing rules and sites | [without a restart](service.md#changing-the-configuration). A new or a removed site cuts WebSockets | without a restart, and nobody is cut. The rules are in evapod's file and not at Cloudflare |
| Starting with the machine | [services](service.md) for Linux and the Mac | the same ones; not tried with `cloudflared` yet |
| Where your web server listens | `http://`, at a host and a port | the same |
| Watching it | `evapod status`, also as JSON, [ends with an error when something needs a person](service.md#being-told-when-something-is-wrong); no metrics for Prometheus yet | the same, and Cloudflare's dashboard |
| Login in front of a site | none, except the link of `evapod share` | Cloudflare Access |
| Large attacks | what your server and its provider withstand | Cloudflare's network |
| HTTP/3, IPv6 for visitors | no HTTP/3; IPv6 is not tested | both, from Cloudflare |

## Before the first release

From this comparison, in the order of what harms somebody most who depends on evapod when Cloudflare is gone:

1. An agent that stands by for a move had no certificate on the day of the move, for up to three hours. *Changed; a test
   shows it.*
2. Service files for systemd and launchd. *Done; on Linux tried with [a real restart](service.md#what-we-tried).*
3. What to copy to be able to set up a lost gateway again. *Done and tried, but not yet with a new address.*
4. `evapod status` as an alarm: an error when a certificate runs out, a site has no agent, or the DNS leads elsewhere. A line in the
   log when a web server fails. *[Done](service.md#being-told-when-something-is-wrong).*
5. A clear sentence when UDP is blocked and the gateway has no relay. *Done; it names both possible causes.*
6. An agent that lets requests finish when it stops. *[Done](service.md#stopping-an-agent).*
7. An agent that reads its rules again without a pause. *[Done](service.md#changing-the-configuration).*

After it: a link or a login for permanent sites, web servers with `https://`, one agent at two gateways, and getting the
certificate before the name moves.
