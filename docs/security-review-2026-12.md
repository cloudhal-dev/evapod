# Security review, December 2026

We read all of evapod's own code as an attacker would, tried what looked weak, and fixed what we found. **This is
not the review that the [roadmap](roadmap.md) asks for in step 7.** The same hands wrote the code, the attacks and
the fixes, with the help of an AI model, and a second reading by a separate AI agent that had not seen our list.
Somebody else still has to look.

## Who attacks

| Who | What they have |
|---|---|
| A visitor | any number of connections, from a few addresses or a whole IPv6 network |
| An agent | a valid key for its own names, and no others |
| Somebody with a code | an invitation, used or not |
| The gateway's owner | sees names and addresses, forwards the bytes |
| Another user of the same machine | sees processes, can connect to local addresses |

Many addresses at once are outside. 16 IPv4 addresses with 256 connections each fill all 4,096 places for visitors,
and evapod does not stop that. It stops one, or a few.

## What we found, and fixed

Nothing let anybody read or change traffic of others, or serve a name that belongs to somebody else. Most findings
are about one visitor or one agent that shuts others out.

"Tried" means the attack worked before the fix. "Read" means we followed it in the code only. The last column says
whether a test keeps watch now.

| | Finding | Severity | How we know | Test |
|---|---|---|---|---|
| 1 | Connections to the relay counted nowhere once they were set up, and a key could have any number, each with up to 32 MB in a queue. One hostile agent could use up the gateway's memory or files. Now four per key. | high | read | yes |
| 2 | One visitor could have any number of requests under way, each with a connection to the origin. Four HTTP/2 connections were enough to use up an agent's open files. Now 256 per address. | high | tried | yes |
| 3 | The gateway allowed 4,096 visitors, but the system usually lets a program open 1,024 files or fewer. Four addresses could shut out everybody. Now it asks for more, and warns. | high | tried | yes |
| 4 | When the gateway had no files left, it could take an agent's unreadable file for a missing right and cut it off. An agent that hears this stops for good. Now such an error changes nothing. | medium | read | yes |
| 5 | Agents that come over the relay counted as one address. One of them could take all places for handshakes and keep the others out. Now each key counts by itself. | medium | tried | yes |
| 6 | Limits for IPv6 counted each /64. A home or a rented server often has 256 or 65,536 of them. Now a /48 has a limit too. | medium | tried on the counters | yes |
| 7 | The code to join was an argument, which other users of the machine can see. `-` makes evapod ask for it. | medium | read | no |
| 8 | A visitor could send `Cf-Access-Authenticated-User-Email` and the like through the `evapod` connector. An origin that moved from Cloudflare may believe it. Now all `Cf-` headers go, and more headers that claim an address. | medium | read | yes |
| 9 | A visitor that sent nothing after the TLS handshake, or answered pings and asked for nothing, stayed for good. So did one that vanished during a WebSocket. | low | read | yes, but not for the one that vanished |
| 10 | HTTP/1.1 headers could be 400 KB for each connection, and nobody counted them. Now 128 KB at most. | low | tried | yes |
| 11 | `CONNECT /public` reached the origin without its path, past the rules. Now 405. | low | tried | yes |
| 12 | Somebody whose code had run out, or was taken back, stayed connected to the relay. | low | read | yes |
| 13 | `revoke` at the same moment as a join could miss the new agent. Now one waits for the other. | low | read | yes |
| 14 | An agent revoked between its handshake and its registration stayed connected, without any name. | low | read | no |
| 15 | The other side's reason for closing, and host names in a code, reached the screen as they were, and could have changed what a terminal shows. | low | read | in part |
| 16 | evapod accepted a folder of rights in which other users can write. | low | read | yes |
| 17 | `revoke APP.example.com` said that nobody has rights, because of the capitals. | low | read | no |
| 18 | `cloudflared` went on when only its guard process was killed. | low | read | yes |

## What held

- **Smuggled requests.** Two lengths, a length next to chunks, a length named in `Connection`: the origin always
  saw one body with one true end. That was the work of the libraries alone, so we now set the length ourselves.
- **Paths.** Dot segments, plain and encoded, with slashes both ways, `*` and absolute addresses reach no origin
  that the rules do not name.
- **Names.** Another host on the same connection, two `Host` headers, a registration for a name of another key, a
  code used twice.
- **The ClientHello**, the first thing that strangers send, is bounded in size and time.
- **Panics.** We found no input from outside that reaches one.
- **Secrets.** No key, code or token appears in logs, errors, or the arguments of a process that evapod starts.

## What stays, and why

- Whoever controls the gateway can stop an agent, by using up its memory or cutting it off, and can claim any
  address for a visitor. They still cannot read what passes. RFC 0001, sections 6 and 7, say so.
- An agent with a key can make the relay hold up to 128 MB (four connections of 32 MB). The library has no
  setting for it. Agents can also send each other packets over the relay, which the other end then refuses. Whoever
  does not trust the owners of the agents should leave the relay off.
- Other users of the machine can claim any visitor's address at the entrance for `cloudflared`, but reach only
  what the rules allow. The README says so.
- A code that is written as an argument stays in the history of the shell. It works once and for ten minutes.
- `TRACE` and other unusual methods reach the origin. Which of them it answers is its own decision.
- If all addresses of a large provider's network share one IPv4 address, they also share its limits.

## What we did not look at

The code of the libraries, apart from the places on the way of an attack; the cryptography; what `cloudflared`
does by itself; Windows; timing as a way to learn something; origins that decode a path twice. No fuzzing. No attack ran
over the internet or against a gateway under full load.
