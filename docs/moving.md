# Moving from one connector to the other

For the day on which your way out does not work any more, or you do not want it any more. evapod never moves by
itself: the other way leads through another company or another server, and that is your decision.

**A name points to one way out.** So the move is a change in the DNS, and it takes as long as the old record is
still remembered elsewhere (its TTL). Prepared beforehand, that is all it takes.

## What stays and what changes

The sites stay as they are, line by line: every `[[connector.site]]` with its `hostname` and `ingress`. Only the
part above them is different:

```toml
[connector]
kind = "evapod"
secret_key_file = "agent.key"
gateway = { id = "...", addresses = ["gateway.example.com:443"] }
```

```toml
[connector]
kind = "cloudflare"
token_file = "tunnel.token"
```

Keep two files, one for each connector. Both can run at the same time next to the same web server, so you can
start the new one and look at it before you touch the DNS.

## From `cloudflare` to `evapod`

1. You need a gateway: a server with a public address. The [README](../README.md#setting-up-a-site) shows how to
   set it up, and how `evapod join` writes the new file.
2. Copy your sites into that file. Each needs a `certificate`, because visitors' encryption now ends on your
   machine and not at Cloudflare:

   ```toml
   certificate = { from = "acme", cache_dir = "acme" }
   ```

3. Start it with `evapod run`. It may stand by like this for as long as you want. It looks every minute where the
   name leads, and orders the certificate when it leads to the gateway. Until then `evapod status` says that somebody
   else answers for the name; with `--standby` it does not count that as a fault. Once a day it asks for a certificate anyway, for networks that cannot reach themselves,
   and the authority refuses.
4. Change the DNS record: instead of the `CNAME` to `….cfargotunnel.com`, an `A` record (and `AAAA`, if it has
   one) with the address of your gateway. If your DNS stays at Cloudflare, switch the proxy off for it ("DNS
   only"), otherwise visitors still go through Cloudflare.
5. `evapod status` shows where the name points now. When it is right and the certificate is there, stop the old
   connector.

Between steps 4 and 5 visitors see an error for a minute or two, because an authority gives a certificate only for a
name that already leads to you. If you own a certificate for the name already, use it
(`certificate = { from = "files", cert_file = "...", key_file = "..." }`) and there is no gap.

**What does not come along:** whatever Cloudflare did besides the tunnel. A login page there (Access), its firewall
and its bot check protect nothing any more once visitors come another way. If your web server relied on a header
such as `Cf-Access-Authenticated-User-Email` to know who somebody is, it needs a login of its own before you move.
evapod removes every header that begins with `Cf-`, because now anybody could send it.

**If your DNS is at Cloudflare and you cannot get in there any more,** you have to move the DNS first: name other
name servers at the company where you registered the domain. That can take a day or two. Keep a copy of your
records somewhere else before you need it.

## From `evapod` to `cloudflare`

1. Install `cloudflared` 2026.5.0 or newer; evapod does not do that. Create a tunnel at Cloudflare, which needs an
   account there and your domain's DNS.
2. Put its token into a file that only you can read, and copy your sites into the new file. `certificate` may
   stay and is not used. The [README](../README.md#going-through-cloudflare) shows the whole file.
3. Start it with `evapod run`. `evapod status` shows the address that the tunnel needs for every site.
4. Add each site to the tunnel with that address. Cloudflare changes the DNS record itself.
5. `evapod status` says for each site whether visitors arrive. When they do, stop the old connector.

**What you give up:** visitors' encryption ends at Cloudflare, which can then read and change everything that
passes.
