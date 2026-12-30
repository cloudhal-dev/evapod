# RFC 0001: evapod

- Status: **Accepted**, 2026-12-28, with two corrections: sections 1 and 6 now say what the `cloudflare`
  connector means for the rules and for the promise. Section 14 was accepted on 2026-12-30
  and is built, and so was section 15. Nothing is released.
- Evidence: [the spike report](../spike-2026-12.md). "Spike §n" below points into it.

## Summary

evapod puts a web server that runs on your own machine on a public host name, without opening a port at
home. A **gateway** on any server with a public address forwards visitors by host name. An **agent** next to
your web server dials out to it, holds the certificate and passes requests on.

It is one program under Apache-2.0. It needs no account anywhere and no service run by its authors. A person
who would rather use Cloudflare can choose that as the way out instead, with the same configuration for the
sites.

## Goals

1. **Nobody is stranded.** Whoever loses one way out, whatever the reason, can move to the other by changing
   the connector and the DNS record. The rules for the sites stay as they are.
2. **The gateway cannot read the traffic it forwards.** The exact promise is in "What we promise".
3. **It works where UDP does not**, without anybody configuring that.
4. **It says what it does.** Which connector, which way, which names, which key: always visible.
5. **Two uses, one program:** a site that stays up, and a page shown to somebody for an hour.

## Not in the first version

- Visitors over HTTP/3, raw TCP or UDP services, and wildcard certificates.
- Load sharing between machines, and more than one gateway for a name.
- User accounts, access control in front of a site, a web interface.
- Any fallback from one connector to the other that happens by itself.

## Terms

| Word | Meaning |
|---|---|
| Gateway | the public side; runs on a server of yours |
| Agent | the private side; runs next to the web server |
| Origin | the web server itself, usually on `localhost` |
| Connector | how an agent reaches the public: `evapod` or `cloudflare` |
| Run | one start of an agent, until it stops |

## Design

### 1. Connectors are a closed list, and a person chooses

`evapod` uses a gateway. `cloudflare` starts `cloudflared` as a child process and keeps it running. The
configuration names exactly one, and evapod **never changes it by itself**: a silent change would send
visitors through a company or a server that the person did not choose.

What evapod does instead is say so. When a connector has been down for a minute, the log and `evapod status`
name the reason, and the steps for moving to the other one. **The DNS record is the limit:** a name points to
one way out, so a move takes as long as DNS does. evapod checks where a name points and shows it.

**The rules for the sites are the same with both.** `cloudflared` does not get a copy of them: it passes every
request to evapod on an address that only this machine can reach, and evapod applies the rules, as it does for
visitors from a gateway. So the tunnel at Cloudflare needs one entry per name, always to the same local address,
and evapod shows it. On that address evapod takes the visitor's address from the header that Cloudflare sets;
from a gateway's visitors it never accepts that header. What only the `evapod` connector needs, such as the
certificate, stays in the configuration and is not used.

For `cloudflare`, the person installs `cloudflared`; evapod never downloads it. evapod checks its version at
the start and refuses one older than a documented minimum. The token is read from a private file and never put
on a command line. The child must not outlive its parent, also when the parent is killed. So a second, small
process of evapod stands between them and holds one end of a pipe; when the other end closes, it ends
`cloudflared`. That works the same on Linux and macOS, and needs no unsafe code.

evapod cannot see the settings at Cloudflare, so it asks for each site over the internet and looks whether the
question arrives at itself. It does so only for names that the running `cloudflared` already has in its list: a
question that comes too early makes resolvers remember that the name does not exist. A request on the local
address without Cloudflare's header is refused: taken for one from this machine, it could get rights at an
origin that trusts its neighbours.

### 2. iroh carries the connection, behind one module

iroh gives three things that this design needs: a peer is identified by its public key, a relay carries the
traffic when UDP is blocked, and a change between the two does not end the connection. The topology does not
need the rest of it, because the gateway has a public address (spike §5).

We use it as a library, unmodified, and keep the way out open:

- **Only the transport module may name a type of iroh.** The rest sees our own `Connection`, `Stream`,
  `PeerKey` and `Endpoint`. A test in CI enforces this. `tests/boundary.rs` is that test.
- The version is pinned exactly. An update is a reviewed change with the whole test suite.
- No public relay, no address lookup, no port mapping, and **no fallback name servers**: without that last
  setting, iroh asks public resolvers when the system's do not answer (spike §3). A test runs both sides with
  every other address forbidden.
- We replace it with a plain QUIC library and our own TCP fallback if an advisory stays unfixed for
  more than 14 days, or if two updates in a year break the pinned interface.

### 3. Several connections per agent

With one connection, all visitors of an agent share the damage of every lost packet: at 1% loss and a 54 ms
round trip they got 0.3 MB/s together. Four connections gave four visitors three to five times as much
(spike §11). So an agent keeps **four connections by default**, and 1 to 16 can be configured.

That does not help a single visitor. BBR congestion control does, and it was faster in nearly every transfer,
but it varied by a factor of ten and dropped after a pause for reasons we do not know. **Cubic stays the
default until step 2 has compared both on a real network**, including what BBR does to other traffic on a home line.
The setting exists from the start. Step 2 has compared them on one home line since: BBR was about twice as fast there, but
what it does to other uploads stayed unclear, so [Cubic stays the default](../internet-2026-12.md).

The gateway gives each new visitor to the next connection of the agent's **newest run**. An older run is used
only when the newest one takes nobody, because an agent that was killed looks alive until its timeout. The run
number is part of the registration. A run that is leaving comes after all others (section 14).

### 4. Names, keys and joining

- **One name belongs to one key.** Two keys for a name are a configuration error.
- **Joining.** `evapod gateway invite app.example.com` prints a code that works once and for ten minutes.
  `evapod join <code>` makes a key on the agent's machine and sends only the public half. The code carries
  the gateway's key, so the agent knows whom it talks to from the first packet on. It also carries a secret key
  made for this one purpose, with which the new agent dials. With `-` instead of the code the command asks for
  it, because other users of a machine can see arguments. So joining works over the relay too, and the gateway
  keeps nothing secret about an invitation.
- **Where that is kept.** Invitations and agents that joined are small files in a folder of the gateway. The
  commands change the files, and the gateway looks every second. Agents can still be named in the
  configuration instead.
- **Revoking** takes effect at once: the gateway closes the key's connections, without a restart. Its visitors
  are cut off with it, and the relay cuts it off too. A key whose names change is cut off for a moment and
  registers again; no other agent notices.
- **A second run of the same key is allowed and shown.** It is what a restart looks like, and also what a stolen
  key looks like. The gateway logs it, and an agent that is pushed aside logs it as an error. That happens
  when the key has 16 connections: the newer run takes the places of the older one, never the other way round.

### 5. Certificates

- The agent orders its own certificate with ACME TLS-ALPN-01, through the gateway and without access to the
  DNS (spike §6). Let's Encrypt is the default; the directory can be changed.
- Failed orders count against limits: Let's Encrypt allows five failed checks per name and hour. So the agent
  first makes the connection that the authority is going to make, to port 443 of the name, and orders when it
  meets itself there. That tests the DNS record, the gateway and the port at once. If somebody else or nobody
  answers, it says so and looks again with growing pauses. Some networks do not let a machine reach its own
  public address, so after ten minutes it orders anyway, but not when the name has no address at all.
- After a failed order it waits 1, 5, 15, 30 and 60 minutes, and then three hours each time.
- It renews when the authority wants it (RFC 9773), otherwise when a third of the lifetime is left.
- `evapod status` shows the CAA record with `accounturi` that ties the name to this agent's ACME account.
  It is one DNS entry, and the best protection against what the next section admits. evapod does not look
  whether the record is there.
- The gateway orders one in the same way, for its relay and under a name of its own. It never has one for a site.
- The account key and the certificate live in a folder that only the owner can read. An agent refuses to
  order when that folder cannot be written, because it would order again on every start.

### 6. What we promise

> The gateway forwards encrypted connections. It has no certificate for your site, and it cannot read what
> passes through it. It does see who connects, to which name, when and how much.
>
> Whoever takes control of the gateway or of the DNS could obtain a certificate of their own and answer in
> your place. The CAA record we show you prevents that for the gateway, at every authority that honours
> `accounturi`. Nothing prevents it for the DNS, because whoever controls it can change the record.

**This is a promise about the `evapod` connector only.** With `cloudflare`, visitors' TLS ends at Cloudflare,
which can read and change everything that passes. That is how the service works and not something evapod can
alter. `evapod status` and the page about choosing a connector say so next to the choice.

The README, the website and the command use this wording and no stronger one.

A consequence: **when no agent is connected, a visitor sees the browser's own error page.** A page of ours would
need a certificate on the gateway. We keep the promise and accept the ugly page.

### 7. Requests

- A rule is a path prefix and an origin on `http://`. What no rule names is a 404. Rules come from the file only, and change only when
  somebody asks for it (section 15).
- **A path with a dot segment has no origin**, encoded or not. The rule would look at one path and
  the origin might open another. The review of the spike found this.
- Headers that claim who the visitor is are removed and set again from what the gateway saw. With the `evapod`
  connector, all that begin with `Cf-` go too: an origin that has moved may still believe them.
- **The origin believes the gateway about the visitor's address.** Whoever controls the gateway can claim any,
  also 127.0.0.1. So an origin must not open anything because of an address alone.
- `CONNECT` gets 405. It names no path, so no rule could be applied to it.
- The length of a body is told to the origin once, by us, and only when it is true.
- A request for another name on the same connection gets 421.
- On port 80 the gateway answers with a redirect to HTTPS and nothing else, and only for names that somebody
  may serve. It listens there only when the configuration says so.

### 8. Limits

| What | First version |
|---|---|
| Time and size of the ClientHello | 5 s, 16 KB |
| Visitors | 4,096 in total, 256 per IPv4 address or IPv6 /64, 1,024 per IPv6 /48 |
| New visitors per address | 50 per second, with a burst of 200; four times that for an IPv6 /48 |
| Requests under way at the agent | 4,096 in total, 256 per IPv4 address or IPv6 /64, 1,024 per IPv6 /48; more get 503 |
| First line and headers of an HTTP/1.1 request | 64 KB, or up to 128 KB if they come at once |
| A connection without a request | ended by the agent after 120 s in which no answer has moved either |
| A visitor that vanished without a word | noticed after about two minutes |
| Connections per key | 16 |
| Window per visitor | 2 MiB |
| **Memory for waiting data, in total** | a quarter of the machine's memory, at least 128 MB |
| A visitor that stops reading | kept for 30 minutes; when the memory limit is reached, visitors go until there is room: of the address that has the most waiting, the one that has waited longest |
| Agent handshakes under way | 256 in total, 32 per address, or per key over the relay |
| Connections to the relay per key | 4 |
| Open files | raised at the start as far as the system lets us, and a warning when that is too few |
| Time until a silent peer counts as gone | 10 s |
| Requests under way when an agent stops | up to 30 s, then they are cut (section 14) |

The total is new. In the spike memory is bounded only per visitor, and 4,096 stalled ones could take about
10 GB (spike §3). With a total, a paused video no longer has to be cut off after two minutes. Nobody can see how
much waits for one visitor, so each one that waits counts with the most it can be: a full window, and the buffer
that the kernel allows its socket at that moment. That buffer is not in the memory of the program, but a container
or a small server has to pay for it all the same, and Linux lets it grow to 6 MB. The address with the most
loses a visitor first, because otherwise a single address could push out everybody who is only paused. For IPv6
a whole /48 counts as one there.

An upload that nobody takes counts in the gateway too. It costs the program almost nothing there, and the kernel
about 5 MB.

`lab/waiting.sh` tests the total with 100 visitors on one machine. The other new figures in this table have not
been tested under load.

**The agent has a total too.** While an origin is slow to read uploads, data waits in the window of the
visitor's stream and in the one that HTTP/2 has for itself, together at most about 3 MB for a visitor. Every
request also has a connection to the origin, and one HTTP/2 visitor can have 256 of them. So their buffers in the
kernel have a fixed size, 128 KB in each direction, and each upload or answer that waits counts with them. An
origin should be near the agent: at 1 ms this allows 160 MB/s for one transfer, at 20 ms 9. The rule
is the same as in the gateway, and so is the default. When a visitor leaves, its connection to the origin is
closed, also when the origin reads nothing; before that, such connections stayed for good. `lab/uploads.sh`
tests the total.

**An agent can have a limit on bandwidth**, one for each direction, off unless it is configured. All visitors
share it and take turns with small pieces, so many large downloads cannot shut out somebody who loads a page.
It counts what visitors get and send; the few percent that the tunnel needs for itself come on top.
`lab/bandwidth.sh` tests it. On one machine 40 Mbit/s came out as 40, and 400 as 344 to 360. Next to ten
downloads that used all of 40 Mbit/s, a new visitor had an answer after 94 ms instead of 4.

Not covered: answers over HTTP/2 to a visitor that stops reading. They are bounded for each visitor only, to 256
requests with 32 KB each.

### 9. One process

Forwarding, the QUIC listener and the relay share a process. Moving the relay out would not protect the rest:
the QUIC listener is open to everybody as well, and one of the advisories hit exactly that (spike §7). So a crash
is answered by a restart from the service manager, and agents come back within the timeout. The relay is on
only when it is configured, and lets in only known keys.

### 10. Updates

The usual tools do not know iroh's advisories (spike §7). So:
- a daily CI job reads the advisory lists of iroh and noq and opens an issue for each new one;
- a fix for a high or critical one is released within 72 hours;
- releases are signed with a key that GitHub does not have, and the command verifies one before it replaces
  itself. `evapod verify` checks a file that somebody downloaded ([how](../releasing.md));
- `evapod gateway` says when it is out of date. It updates itself only when asked to, or when the
  owner has switched that on.

### 11. Protocol versions

The application protocol name carries the version. A gateway speaks its own version and the one before it for
at least six months, so a gateway can always be updated first. Until the first release, versions change
without that promise. The change in section 14 keeps it all the same, so that it is tried once before it counts.

### 12. A page for an hour

`evapod share 3000` publishes a local port under a random name below the gateway's own domain, until the
command ends. It needs one wildcard DNS record for the gateway and no wildcard certificate, because each
name gets its own. Two things to know: names in certificates are public, so a random name is **not a secret**
(strangers [came within a second](../internet-2026-12.md#showing-a-page-for-an-hour));
and an authority limits how many certificates a domain gets per week, so each agent gets one such name and
keeps it.

The name comes with a code, like any other (section 4): `evapod gateway invite --share` makes one of 60 random
bits. So the owner of the gateway decides who can share, sees it in `evapod gateway agents` and can take it back.
Only one `evapod share` runs at a time for a name, because two would take turns with the visitors.

*Added on 2026-12-29.* Visitors need more than the name. The command prints a link with a key of 128 random bits in its
path (`/.evapod/<key>`). The agent answers it with a cookie and sends the browser on to `/`. It answers every other
request without that cookie with 403, before the origin hears of it, WebSockets included.

- After the link the browser is at `/`, so the key is in no address of a page. The agent takes it out of the cookies, and
  out of a `Referer` if it got there after all: the origin and its logs do not see it. The gateway does not either, because the visitor's TLS ends at the agent. Only
  somebody who types the link with `http://` sends it to port 80 for all to read.
- The cookie's name begins with `__Host-`, so nobody else who shares under the domain can set it. They can delete it:
  for a browser, the whole domain is one site.
- For the same reason the cookie would go along when another shared page asks for something here. The agent refuses that
  by `Origin` and `Sec-Fetch-Site`, also in a frame. Following a link works.
- It refuses the script of a service worker. The name stays the same, so a worker would answer for what is shared next,
  also in place of the link.
- The key is new each time, and it ends after 8 hours unless somebody says otherwise. What is shared next week is not for
  whoever got a link today.
- It is a key to a door and no login: it cannot tell who somebody is, and whoever passes the link on lets others in.
- `--public` leaves it away, for visitors that are programs.

### 13. Post-quantum cryptography

*Added on 2026-12-28.* Somebody can record encrypted traffic now and read it when there is a quantum computer
that breaks today's key exchange. X25519MLKEM768 (RFC 10024) prevents that: it joins today's method with one
that is believed to withstand such a computer. evapod uses it by default, and there is no switch to turn it off.

| Connection | Key exchange |
|---|---|
| Agent and gateway, directly or over the relay | **always post-quantum.** Both ends are evapod, so nothing older is let in |
| Visitor and agent | post-quantum with every browser that can, also when it asks for the older one first. Others get what they know, because locking them out would help nobody |
| Agent and certificate authority | post-quantum if the authority can; nothing secret passes there |
| `cloudflared` and Cloudflare | post-quantum by default, says Cloudflare. evapod cannot see it. The oldest `cloudflared` it accepts (section 1) is at least 2026.5.0, the first with X25519MLKEM768 on both of its transports |
| Agent and origin | plain HTTP. It should not leave the machine |

**What is not post-quantum: the proof of who somebody is.** Keys of agents and gateways are Ed25519, and
certificates are signed the way authorities sign them today. That does not weaken what is recorded now: to
pretend to be somebody, an attacker needs the quantum computer at the moment of the connection. iroh plans
other identities for its version 2, and Let's Encrypt plans post-quantum certificates for 2027. evapod follows
when they are there.

### 14. An agent that stops

*Added on 2026-12-30.* Until now an agent that stops cuts every download and upload under way, also when another agent stands by
and takes the new visitors. So somebody notices every update of evapod. This section is about the `evapod` connector: `cloudflared` has a
way of its own, and evapod waits for it already.

1. On `SIGTERM` or Ctrl-C, `evapod run` tells the gateway: **I am leaving**.
2. The gateway notes that for the whole run, whichever connection it hears it on. From then on this run comes last for new visitors: first the
   newest run that is not leaving, then the other ones. So another agent that stands by gets them at once. After it has
   opened a stream for a visitor the gateway looks again, and takes the next agent if this one has begun to leave. An older agent behind the relay
   does not count: it hears nothing as long as a newer one uses the relay too, and the gateway cannot see whether that one does.
3. The agent finishes what is under way and says goodbye to its visitors, so that they come back on a new connection.
4. It ends when nothing is under way, but not within a second of the gateway's confirmation, because a visitor may still be on the way to it. At the
   latest it ends 30 seconds after the signal. What is left then is cut, and the log says how many requests
   that were. When it has no connection to the gateway any more, it ends at once, because nothing can be finished.

**The only agent goes on taking visitors while it leaves.** Otherwise a restart would take the site away for up to 30 seconds because one
person has a large download, and that would be worse than today. The price: somebody with a slow download or upload, by accident or on purpose, makes such
a restart take the whole 30 seconds, and whoever came last is cut at the end, as today.

**What is under way:**

- A request, until the gateway has confirmed the last byte of its answer. When the agent has only written it, much can still be waiting on
  a slow line. The gateway passes on what it has, also when the agent is gone by then.
- A new visitor, until the first answer. Browsers do not always try again when a new connection closes without one. This has its limit in the
  time for the TLS handshake and 5 seconds after it, because browsers also open connections that they do not use.
- A goodbye, until it is over: for HTTP/2 one round trip, and at most 5 seconds.
- **Not** a WebSocket, and not a stream of events that a browser's `EventSource` has asked for (`GET` with `Accept: text/event-stream`, and an answer
  with that `Content-Type`). They have
  no end to wait for, so one open page would make every stop take 30 seconds. When nothing else is left on a connection, the agent ends them. Those that begin on
  a connection that came after the signal stay until the agent ends: no other agent was there for them, and they would only come back again and again. Browsers
  open such a stream again by themselves, and a page with a WebSocket has to be able to. Other answers without an end do count, such as a
  camera's picture.

**The goodbye.** HTTP/2 has one, and no request gets lost by it if the agent waits for its end. HTTP/1.1 can only say it together with an answer that has not begun. A quiet
connection is just closed, and a request that a browser sends in that very moment is lost, as with every web server that closes quiet connections. That moment is as
long as one round trip to the visitor.

**What ends without waiting:**

- **`evapod share`.** Whoever presses Ctrl-C there wants the page to be gone.
- **An agent that takes longer than 35 seconds.** The gateway closes its connections then. Otherwise somebody with a stolen key could stay for good
  and look like an agent that stops. Now they have to come back every 35 seconds, and the log of the gateway shows each time.
- **A key without rights.** Revoking cuts a leaving agent as fast as any other. Its connections stay in the list of the key and count among the 16. When a
  place is needed, those of a leaving run go first, also for an older run. That is the one exception to section 4.
- **A second signal,** for somebody who does not want to wait.

An agent that leaves begins no new connections to the gateway, also when the names of its key change, and orders no certificates. Leaving cannot be
taken back: the same key comes back as a new run. `evapod status` shows it on both sides, and does not end with an error because of it.

**The protocol becomes `evapod/4`.** The change is small: the agent keeps its half of the stream open on which it has registered. When it ends that
half, it is leaving, and the gateway ends its own to confirm. There is no new message to read, and it can happen only once.
Whenever an agent gives up a connection for another reason, it resets that half instead, and the gateway never takes a reset or a lost
connection for leaving. Anything else that an agent sends there, or on another stream, closes its connection.

Both sides also speak `evapod/3` for as long as section 11 says, and take the newer one when both know it. An agent of that version stops as it does today, and a newer
agent does the same when its gateway only knows that version. So it does not matter which one is updated first.

The agent waits 2 seconds at most for the confirmation, within the 30. There is no setting for the time. The service files and the examples
for containers already allow 45 seconds. **Without them it can be too short:** `docker stop` gives 10 seconds on its own. Then the agent is killed, and the gateway
notices that only after 10 more.

What this does not solve:

- **A gateway that stops** still cuts everybody. It has nobody to pass them to.
- **An update by starting a second agent first, when the gateway has a relay.** The relay delivers only to the agent that connected last. An older
  one that needs it loses its visitors before it is told to stop. One that reaches the gateway over UDP can lose downloads too, because
  iroh chooses one way for each key and not for each connection ([issue 77](https://github.com/cloudhal-dev/evapod/issues/77)). Such an agent is restarted instead.
- **Standing by needs a certificate** (section 5). A visitor who is sent to an agent without one gets an error, as today.
- **A machine that shuts down** stops the web server too, and nothing says which one goes first.

Other ways we looked at:

- **A message of its own on a second stream.** It needs a limit, a parser and an answer for more than one, and says nothing more.
- **No message; the agent allows no more streams.** QUIC cannot take back what was allowed before, and the gateway could not tell it from a slow agent.
- **No new visitors for the only agent either.** It would come to an end sooner. But then a restart takes the site away for as long as the
  slowest download.

It is done when a test shows, with delay on the line, that a long download, an upload and a slow HTTP/2 visitor get everything while new visitors go to
the other agent.

### 15. Changing the configuration of a running agent

*Added on 2026-12-30.* Before, a changed path needed a restart. That cut every WebSocket, for a change that often concerns nobody who is connected.

**`SIGHUP` makes `evapod run` read its file again,** as the gateway does already. `systemctl reload` sends it.

| What has changed in the file | What happens |
|---|---|
| The rules of a site | The next request goes by the new ones, also on a connection that is open. Requests under way and WebSockets go on with the old ones. Nobody is cut |
| A site is new or gone | The agent connects to the gateway again with the new sites. The old connections leave as in section 14: requests get up to 30 seconds, and WebSockets are cut |
| Certificate files have new contents, or the certificate comes from somewhere else | The next visitor sees the new certificate. Nobody is cut. While an authority has not given one yet, visitors see the one from before |
| Anything else: the gateway, the key, limits | Nothing. The log names what needs a restart |

The accepted text had the third row like the second one. While it was built, we saw that it need not be: the gateway never sees a certificate, so it need not
hear of a new one.

With `cloudflare`, the first two rows both work like the first one: the names are in the DNS at Cloudflare, and `cloudflared` need not know.

**All or nothing.** The whole file is read and checked before anything changes, with the certificates it names. With a mistake in it, the agent
goes on as before. A file on a disk that does not answer is a mistake after 10 seconds, and stops nobody until then. The log says what is wrong, and so does `evapod status`, until a good file was read. With another connector in the file the agent takes
nothing from it.

**A site that is gone** is not served any more: the gateway sends nobody, and its certificate is not renewed. The certificate and its key
stay in the folder, because a name that comes back should not need another order.

**A new command, `evapod check <file>`,** reads the file of an agent or a gateway in the same way, says what is wrong and changes nothing. A signal has no
answer, so without this `systemctl reload` would report success for a file that was refused. The service files call it before they send the signal.

**`SIGHUP` in a terminal still ends the agent.** A terminal sends it when somebody closes the window, and nobody expects a page to stay public after
that. So it means "read again" only when standard input is not a terminal.

**The limits** of section 8 hold for both sets of connections together, and there is one pool of memory. A second change that comes while connections of the one before still
leave waits until they are gone. They begin to leave when the first new connection is there, and take 30 seconds at most. As long as no new
one comes up, they stay, and another change takes the place of the one that waits. So there are never more than two sets, and with 8 connections or fewer in the file both fit into the 16 of a key. With
more, the new set has as many at first as fit, and the rest when the old ones are gone. With all 16, the gateway closes one to make room for the first, and
what is under way on that one is cut.

What this does not solve: names still need the gateway's permission, and a new one its DNS record. An older gateway does not know what leaving is, so it sends new
visitors to the newer connections anyway, but what is under way on the old ones is cut.

Other ways we looked at:

- **Watching the file.** An editor saves half-finished files, and a change should happen when a person wants it.
- **A command that talks to the running agent.** The status socket only answers questions. If it could change things, whoever reaches it could too.
- **Always connecting again.** Simpler, with one way instead of two, but it cuts WebSockets for a changed path.
- **A message to the gateway with the new names.** It would need a new version of the protocol. Connecting again needs none.

It is done when tests show that a request under way finishes while the rules change, that a WebSocket stays open then, that a file with a mistake changes nothing, and
that a new site is served and a removed one is not.

## Order of work

Each step ends with something that can be checked.

| Step | Done when |
|---|---|
| 1. Transport behind our own types, several connections, limits in total | the tests pass, and the check that only one module names iroh is on |
| 2. **Linux, on a real server** | function, throughput, loss and a week's memory are measured between a home network and a small server; a real browser was used |
| 3. Joining, revoking, reload, status, the agent's limit on bandwidth | a person can set up a site from the README alone, in ten minutes |
| 4. Certificates against a real authority | issued and renewed in its staging environment; the CAA record tested |
| 5. `evapod share` and the redirect on port 80 | |
| 6. `cloudflare` connector complete | tested with the real `cloudflared` |
| 7. Security review by somebody who did not write it, signed releases | no open finding of high or critical severity |
| 8. First public release, 0.1 | steps 1 to 7 |

Step 2 can still change this design. Nothing about speed is promised before it.

## Alternatives

- **A plain QUIC library and our own TCP fallback.** Fewer packages and less foreign code, but the identity
  check and the fallback would be ours to write and keep secure. It is the planned exit, not the start.
- **Go.** The proxy, the certificates, cross-builds and vulnerability tools are easier there. The connection
  between gateway and agent, which is the hard part, would be ours to write (spike §5).
- **Certificates on the gateway.** Simpler, with a readable error page, and the gateway reads everything. It is
  the reason not to.
- **Changing connectors automatically.** It cannot work without control of the DNS, and it would route visitors
  through somebody the owner did not choose.

## Decided with the acceptance

1. **Windows** comes after 0.1. Nothing was tried there.
2. **A week is enough for step 2**, on a small Linux server that the owner of the project names. It keeps
   running after that, until the release.
3. **Cubic stays the default.** Step 2 measures both on a real network and decides (section 3).
4. **An agent gets its own limit on bandwidth**, off unless it is configured, so that visitors cannot fill a
   home connection. It comes with step 3.
