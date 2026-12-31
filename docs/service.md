# Running for good

What it takes so that your sites come back by themselves when a machine restarts, and so that you can set up a lost machine
again. In the guide in the [README](../README.md#setting-up-a-site), evapod ends with the terminal.

`install.sh` has put the program into `/usr/local/bin` already; then leave out the line that does it here. It does not bring the files in
`service/`. They are in the [archive of the release](releasing.md#checking-a-release), so fetch and unpack that one, and copy them from its folder.

## The gateway, on Linux with systemd

Stop the gateway in your terminal. Put the program where the service looks for it, and make a user that can do nothing else:

```bash
sudo install -m 755 evapod /usr/local/bin/evapod
```

```bash
sudo useradd --system --home-dir /var/lib/evapod --create-home --shell /usr/sbin/nologin evapod
```

Move `gateway.toml` and what belongs to it there. `acme` is there only if you use `[relay]`. Paths in the file start at its own
folder, so nothing in it changes:

```bash
sudo mkdir /var/lib/evapod/gateway && sudo mv gateway.toml gateway.key state acme /var/lib/evapod/gateway/
```

```bash
sudo chown -R evapod:evapod /var/lib/evapod && sudo chmod 700 /var/lib/evapod /var/lib/evapod/gateway
```

Then install [the service](../service/evapod-gateway.service) and start it, now and at each start of the machine:

```bash
sudo cp service/evapod-gateway.service /etc/systemd/system/
```

```bash
sudo systemctl enable --now evapod-gateway
```

From now on, ask as that user. The log is in `journalctl -u evapod-gateway`:

```bash
sudo -u evapod evapod status /var/lib/evapod/gateway/gateway.toml
```

```bash
sudo -u evapod evapod gateway invite /var/lib/evapod/gateway/gateway.toml app.example.com
```

The service cannot write anywhere but in its folder. If your certificates come from files, they have to be where the user
`evapod` can read them, and not in somebody's home.

## The agent, on Linux with systemd

The program and the user are made in the same way. If you have an agent already, stop it in your terminal and move its folder:

```bash
sudo mv my-agent /var/lib/evapod/ && sudo chown -R evapod:evapod /var/lib/evapod/my-agent
```

If you have none, join as that user; `-` makes evapod ask for the code:

```bash
sudo -u evapod evapod join - http://127.0.0.1:3000 /var/lib/evapod/my-agent
```

The name of the folder comes after the `@`, so one machine can have several agents. For the engine `cloudflare`, make the
folder yourself and put `agent.toml` and the token into it, both owned by `evapod` and the token with `chmod 600`.

```bash
sudo cp service/evapod-agent@.service /etc/systemd/system/
```

```bash
sudo systemctl enable --now evapod-agent@my-agent
```

Your web server has to start by itself as well. Until it does, visitors get the answer 502.

## The agent, on a Mac

Stop the agent in your terminal. Keep its folder outside of Desktop, Documents and Downloads, because macOS can refuse them
to a service. Put the program in place:

```bash
sudo mkdir -p /usr/local/bin && sudo install -m 755 evapod /usr/local/bin/evapod
```

Copy [`io.github.cloudhal-dev.evapod.plist`](../service/io.github.cloudhal-dev.evapod.plist), and write your user name and the folder of your
agent into it. Then:

```bash
sudo install -m 644 io.github.cloudhal-dev.evapod.plist /Library/LaunchDaemons/
```

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.cloudhal-dev.evapod.plist
```

It starts with the Mac, before anybody logs in. If the disk is encrypted with FileVault, somebody has to type the password
after each restart first. A Mac that sleeps serves nobody.

## Changing the configuration

An agent reads the sites and their rules in its file again when somebody asks for it. A changed path or another web server cuts nobody: the next
request goes by the new rules, and what is under way ends by the old ones, WebSockets too. On Linux:

```bash
sudo systemctl reload evapod-agent@my-agent
```

This looks at the file first. With a mistake in it the command fails, evapod goes on as before, and this says what is wrong:

```bash
sudo -u evapod evapod check /var/lib/evapod/my-agent/agent.toml
```

On a Mac nothing looks at the file first, so do both:

```bash
evapod check /usr/local/var/evapod/my-agent/agent.toml && sudo launchctl kill SIGHUP system/io.github.cloudhal-dev.evapod
```

- **All or nothing.** evapod reads the whole file, with the certificates that it names, before it changes anything. When it does not take a file that
  it was told to read, `evapod status` says why until it has taken a good one.
- **A site that is new or gone** makes the agent connect to the gateway again. New visitors normally notice nothing. What is under way gets 30
  seconds at most, and WebSockets and streams of events are cut, also those of the other sites. A gateway of an older version cuts everything that is under way. A
  second change of this kind waits until the first is over.
  When the agent cannot connect with the new sites, the connections from before stay, and `evapod status` says why.
- **For a new name** make its record in the DNS first. Then let the gateway allow it; for an agent that is connected, that cuts all its connections for a
  moment. Then reload the agent.

  The gateway allows it with a section in `gateway.toml`, next to what the agent may do since it joined. `evapod gateway agents` shows the key:

  ```toml
  [[agent]]
  key = "<the 64 characters of the agent's key>"
  hostnames = ["two.example.com"]
  ```

  Then `sudo systemctl reload evapod-gateway`, and after that the agent.
- **A certificate from files** that you have renewed is shown to the next visitor, and nobody is cut. The program that renews it can do this by
  itself, but the files have to be where the agent can read them: copy both into its folder, owned by `evapod`, the key with `chmod 600`, and
  then reload.
- **A site that is gone** is not served any more. Its certificate is not renewed, but it stays in the folder together with its key, in case the name comes back.
- **Everything else needs a restart:** the gateway, the key, limits, bandwidth. The log names what has changed and is not in force yet. With another engine
  in the file, evapod takes nothing from it before a restart.

With `cloudflare` all of this works too, and no change of the sites cuts anybody. A new name needs its entry in the settings of the tunnel.

An `evapod run` whose standard input is a terminal ends when it gets `SIGHUP`, because a terminal sends that when somebody closes the window. The gateway
reads only its `[[agent]]` sections again.

`evapod check` reads a file without changing anything, for an agent and for a gateway. It asks nobody. So it does not see whether the gateway
allows a name, whether an authority gives a certificate for it, whether evapod can write that into its folder, or whether `cloudflared` is installed.

## Stopping an agent

An agent that is stopped, restarted or updated by its service first finishes what is under way: downloads, uploads and pages that load. That
takes a second or two when nobody is connected, about five when a browser keeps a connection that it does not use, and at most 30 seconds. What
is left then is cut, and the log says how many requests that were. The service files give it 45 seconds. `evapod run` in a terminal does the
same after Ctrl-C, and a second Ctrl-C ends it at once. `evapod share` always ends at once.

In any case the agent then waits until the gateway has confirmed the end. That takes a moment, and 5 seconds at most when the line is slow.

All this is about the `evapod` connector. With `cloudflare`, `cloudflared` finishes the requests in its own way, for up to 30 seconds. A second
Ctrl-C changes nothing there, and `evapod status` does not show that it stops.

- **It goes on taking visitors meanwhile,** unless another agent with the same key is connected to the gateway. Then that one gets
  them from the first moment on. So for an update that nobody notices, start the new agent before you stop the old one. The new one needs a
  copy of the whole folder: the key, and also `acme` if evapod has ordered the certificate. It gets all visitors as soon as it is
  connected, and without a certificate it can answer nobody.
- **Do not do that when the gateway has a `[relay]`.** Then downloads from the old agent can stop moving as soon as the new one is there, and
  they are cut in the end, [also when both reach the gateway over UDP](https://github.com/cloudhal-dev/evapod/issues/77). Restart the service
  instead. The old agent then takes visitors until it ends, and the site is away only until the new one has connected.
- **Open WebSockets are cut** at once, and so are streams of events (`EventSource`) as soon as nothing else is left on their connection. They have
  no end to wait for. Browsers open such a stream again by themselves; for a WebSocket the page has to do it. Those on a connection
  that begins after the signal, when there is no other agent, stay until the agent ends.
- `evapod status` shows on both sides that an agent is stopping.
- **Both sides need this version of evapod.** With an older one on either side an agent stops as before, and cuts what is under way.
  It does not matter which side you update first.

A gateway that stops cuts every connection. Nobody else could take them.

## When the gateway does not allow an agent any more

`evapod gateway revoke` also works while `gateway.toml` has a wrong name or value in it, and ends with an error then: it takes the rights of an
agent that joined, but cannot see whether the file gives the same name to somebody. If a line cannot be read at all, such as one without its
closing quote, it takes nothing and says so.

After `evapod gateway revoke`, `evapod run` in a terminal ends and says why. The services go on: they ask the gateway again,
soon at first and then every five minutes, and `evapod status` says what is wrong. There are two ways back.

- **The owner of the gateway allows the same key again,** with an `[[agent]]` section in `gateway.toml` and `sudo systemctl reload
  evapod-gateway`. Then the agent is back within five minutes, or at once if you restart its service.
- **The owner makes a new code.** It works with a new folder, because the agent gets a new key. On Linux, stop the service, put the old folder
  aside and join:

  ```bash
  sudo systemctl stop evapod-agent@my-agent && sudo mv /var/lib/evapod/my-agent /var/lib/evapod/my-agent-old
  ```

  ```bash
  sudo -u evapod evapod join - http://127.0.0.1:3000 /var/lib/evapod/my-agent
  ```

  If evapod had ordered the certificate, copy `acme`. Then the certificate and its CAA record stay as they are:

  ```bash
  sudo cp -a /var/lib/evapod/my-agent-old/acme /var/lib/evapod/my-agent/
  ```

  Whatever you had changed in `agent.toml`, such as rules, the bandwidth or a certificate of your own, change it in the new one too.
  `secret_key_file` and `[connector.gateway]` stay as `evapod join` has written them. Then start the service:

  ```bash
  sudo systemctl start evapod-agent@my-agent
  ```

  On a Mac it is the same in the folder that the service uses. Stop it with
  `sudo launchctl bootout system/io.github.cloudhal-dev.evapod`, and start it as above.

  For [`evapod share`](../README.md#showing-a-page-for-an-hour) it is the same: move its folder away and use the new code.

If the network of the agent blocks UDP, and it is started after it was revoked, it cannot tell the reason: the relay lets nobody
through who has no rights, so all it sees is that nothing answers.

If the folder was stolen, do not copy `acme`: see [below](#what-to-keep-a-copy-of).

## Being told when something is wrong

evapod sends no messages, but `evapod status` ends with an error when something needs a person, and says what:

| | At the gateway | Next to your web server |
|---|---|---|
| evapod is not running, or not connected | yes | yes |
| an agent is not connected (one that only shares a page may be away) | yes | |
| the gateway does not allow a name | | yes |
| there is no certificate, or evapod could not renew it for long | for its relay | yes |
| a certificate from files runs out within 14 days, or is in the last third of a short life | for its relay | yes |
| the name leads elsewhere in the DNS | | yes |
| your web server took no connection after a visitor came, and still takes none | | yes |

So let the machine ask every five minutes. On Linux, a file `/etc/cron.d/evapod` with this line does it. Right after a start evapod
may still be connecting, so it asks again after a minute before it says anything. `/path/to/your-command` stands for whatever
sends you a message. It gets the text, and gets it again every five minutes until all is well:

```text
*/5 * * * * evapod /usr/local/bin/evapod status /var/lib/evapod/my-agent/agent.toml >/dev/null 2>&1 || sleep 60; text=$(/usr/local/bin/evapod status /var/lib/evapod/my-agent/agent.toml 2>&1 >/dev/null) || /path/to/your-command "$text"
```

- **`--standby`** is for an agent that waits while another one serves, such as [before a move](moving.md). It gets no certificate from an
  authority until the name leads to it, and that is no fault.
- **`--no-dns`** leaves out where the names lead. Use it if your network gives this machine other addresses than visitors get.
- **`--json`** gives the same list in `problems`, for a program. `about` stays the same as long as a problem lasts; `what` can
  contain how long it has lasted.

What it does not notice:

- A machine that is off tells nobody. So let another one open your site from time to time. That also finds most of the following.
- A web server that takes connections and then closes them without an answer. There is a line in the log, at most one an hour.
- A web server that never answers, or answers with an error of its own. The log says nothing about these.
- A certificate from files that is not valid yet.
- An old IPv6 address of your site in the DNS, if evapod knows the gateway only by its IPv4 address. The text shows both.
- With Cloudflare, whether visitors arrive behind a login: evapod's own question does not get through it either.

## What to keep a copy of

Copies must be encrypted or in a place that only you can read.

| | Lost | In the wrong hands |
|---|---|---|
| `gateway.key` | make a new one, and write its public half as `id` into the `agent.toml` of every agent | somebody can pose as your gateway to your agents: at once if you use `[relay]`, otherwise if they also get your address or your DNS. The key alone does not let them read what visitors send |
| `state/` | the agents that joined with a code have to join again | they learn which names there are |
| `gateway.toml` | you write it again | the same |
| an agent's folder | revoke it and join again; its certificate is ordered again | they can serve your names, **and read what visitors send**: see below |

**If an agent's folder was stolen,** revoke the agent at once. That closes the way through your gateway, but the thief still has the
certificate, which stays valid until it runs out, and the account at Let's Encrypt. So join again into a new folder without
the old `acme`, and change the CAA record if you have one: `evapod status` shows the new one.

The folder `acme` holds an account and certificates. Without them everything is ordered again, and Let's Encrypt gives
[only a few for the same name each week](https://letsencrypt.org/docs/rate-limits/). So take the whole folder. This runs on your own machine, while the gateway goes on, and replaces the last copy
only when the new one is complete. It needs `sudo` without a password on the server:

```bash
(umask 077; ssh you@gateway.example.com 'sudo -n tar -C /var/lib/evapod -cz gateway' > new.tar.gz && tar -tzf new.tar.gz > /dev/null && mv new.tar.gz gateway-backup.tar.gz)
```

For an agent it is the same with its folder. "socket ignored" is no error.

Make a new copy whenever an agent has joined, **and whenever you have revoked one**.

## When the gateway's server is lost

1. Make sure that the old server does not come back: two gateways with one key take the agents from each other.
2. On the new server, open the same ports (443 for TCP and UDP, 80 for TCP), put the program in place and make the user, as above.
3. Unpack the copy:

   ```bash
   sudo tar -C /var/lib/evapod -xzpf gateway-backup.tar.gz && sudo chown -R evapod:evapod /var/lib/evapod
   ```

4. **Look who has rights.** An agent that you revoked after the copy was made has them again:

   ```bash
   sudo -u evapod evapod gateway agents /var/lib/evapod/gateway/gateway.toml
   ```

   ```bash
   sudo -u evapod evapod gateway revoke /var/lib/evapod/gateway/gateway.toml app.example.com
   ```

   One that joined after it has none and must join again.

5. Install the service and start it.
6. Change the DNS records of the gateway and of your sites to the new address, `AAAA` and wildcards for sharing too. Agents look the name up again by themselves, so
   nothing changes on their machines. An agent that has only a number under `addresses` needs the new one.

Without a copy, set up a new gateway and make one code for each agent, with all its names. On each machine join into a new
folder, and copy the old `acme` into it: then the certificate and the CAA record stay as they are.

## What we tried

On 2026-12-29, on a small rented server with Ubuntu 26.04 and systemd 259. A visitor asked over the internet four
times a second.

| | The sites were away for |
|---|---|
| the server restarted, with the gateway and an agent on it | 19 seconds |
| the same, for an agent at home behind a router, which only had to connect again | 22 seconds |
| the gateway was killed | 11 seconds |
| the gateway was deleted with everything it had, and set up again from the copy as above | 11 seconds after we began; both agents came back by themselves |

We also cut the power in the moment in which `evapod gateway revoke` and `evapod keygen` had ended. Before, the agent had its rights again
afterwards and the new key was gone, because the system had not written either to the disk yet. Now both commands wait for
the disk, and everything was as they had said.

On a Mac we started the service without `UserName`, for one user and not for the system, and killed evapod: it came back
within 14 seconds.

On 2026-12-30, an AI agent that had only these pages set up both services from an archive of 0.0.1, in containers with systemd. `systemctl reload` took
a good file and refused a bad one, on both sides and during a download.

**Not tried:** a restart of a Mac, a Raspberry Pi, `cloudflared` inside the service for Linux, and a move to a server with
another address, including the change in the DNS.
