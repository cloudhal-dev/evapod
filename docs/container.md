# In containers

For a server on which everything else runs in containers too. Without that, [the service](service.md) is simpler, and it shuts evapod
in better than Docker does by itself. **evapod is still for trying only**, see the [README](../README.md).

The image is `ghcr.io/cloudhal-dev/evapod`. `0.0.1` is one version and never changes. Name the whole version: `0.0` is always the newest of
the early ones, and each of them can need a hand. For the same reason there is no `latest`. It holds evapod on Debian's C library, without a shell and without OpenSSL. It does not hold
`cloudflared`: for the engine `cloudflare`, use the service.

Debian's packages in it are unchanged and have their own licences, among them LGPL, GPL-3 with GCC's exception, and MPL. The image names
each package, and [`IMAGE-SOURCES`](../release/IMAGE-SOURCES) says where its source is.

## The gateway

Make a folder `gateway` with `gateway.toml` from the [README](../README.md#setting-up-a-site) in it, and next to it a file `compose.yaml`.
`user` is who owns the folder: `id -u` and `id -g` say it. evapod needs no root, also for port 443.

```yaml
services:
  gateway:
    image: ghcr.io/cloudhal-dev/evapod:0.0.1
    command: gateway gateway.toml
    user: "1000:1000"
    ports: ["443:443", "443:443/udp", "80:80"]
    volumes: ["./gateway:/var/lib/evapod"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
    stop_grace_period: 45s
    logging: { options: { max-size: 10m, max-file: "3" } }
```

```bash
docker compose run --rm gateway keygen gateway.key
```

```bash
docker compose up -d
```

Every other command goes to the one that runs:

```bash
docker compose exec gateway evapod gateway invite gateway.toml app.example.com
```

```bash
docker compose exec gateway evapod status gateway.toml
```

## The agent

Your web server is another container, and evapod finds it by its name. `127.0.0.1` would be evapod's own container. The web server
needs no `ports`, so nobody gets to it except through evapod. Make an empty folder `evapod` first; otherwise Docker makes it, and it
belongs to root.

```yaml
services:
  evapod:
    image: ghcr.io/cloudhal-dev/evapod:0.0.1
    command: run --keep-trying my-agent/agent.toml
    user: "1000:1000"
    volumes: ["./evapod:/var/lib/evapod"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
    stop_grace_period: 45s
    logging: { options: { max-size: 10m, max-file: "3" } }
  web:
    image: nginx
    restart: unless-stopped
```

evapod asks for the code from the gateway, and then writes `my-agent`:

```bash
docker compose run --rm evapod join - http://web:80 my-agent
```

```bash
docker compose up -d
```

```bash
docker compose exec evapod evapod status my-agent/agent.toml
```

## What is different from the service

- **Visitors over IPv6 can all look the same.** If the network of the containers has no IPv6, Docker hands these visitors on under its own
  address. Then the limits for one visitor count for all of them together, and your web server sees a wrong address. Either have no `AAAA`
  record, or do both: write `[::]` instead of `0.0.0.0` everywhere in `gateway.toml`, which takes visitors and agents of both kinds,
  and add this to its `compose.yaml` (Docker 27 or newer). One without the other shuts visitors over IPv6 out:

  ```yaml
  networks: { default: { enable_ipv6: true } }
  ```

- **Being told when something is wrong:** what [service.md](service.md#being-told-when-something-is-wrong) says holds here too, but with this
  line. It runs as `root`, because it needs somebody who may use Docker:

  ```text
  */5 * * * * root s="/usr/bin/docker compose -f /path/to/compose.yaml exec -T evapod evapod status my-agent/agent.toml"; $s >/dev/null 2>&1 || sleep 60; text=$($s 2>&1 >/dev/null) || /path/to/your-command "$text"
  ```

- **After a change in `agent.toml`,** or in the `[[agent]]` sections of `gateway.toml`, look at the file, and then ask evapod to [read it
  again](service.md#changing-the-configuration):

  ```bash
  docker compose exec evapod evapod check my-agent/agent.toml
  ```

  ```bash
  sudo kill -HUP "$(docker inspect -f '{{.State.Pid}}' "$(docker compose ps -q evapod)")"
  ```

  Not with `docker compose kill`: Docker takes every signal that it sends for the wish that the container ends, and does not start it again after a
  crash. With `tty: true` in the compose file the signal does nothing.
- **What to keep a copy of** is the same: the folder with the keys.
- An update is `docker compose pull` and `docker compose up -d`. An agent first [finishes what is under
  way](service.md#stopping-an-agent), and a gateway cuts all connections. Keep `stop_grace_period`: without it Docker gives an agent only 10
  seconds.

`lab/container.sh <image>` starts a gateway and an agent with these settings and lets visitors come over IPv4 and IPv6, before each release.
The compose files and the line for cron we tried by hand. All of it with Docker on Linux only, not with Podman or Kubernetes.

## Checking the image

Docker believes the registry, and the registry believes our GitHub account. Our own signature is on a file of the release, with the same
image in it. So fetch `evapod-0.0.1-container.tar`, `SHA256SUMS` and `SHA256SUMS.sig` from the release and [check the
file](releasing.md#checking-a-release). Then read the image's digest out of it:

```bash
tar -xOf evapod-0.0.1-container.tar index.json
```

Write that digest into `compose.yaml` instead of the version, and Docker runs this image and no other:

```yaml
    image: ghcr.io/cloudhal-dev/evapod@sha256:...
```

GitHub's attestation can be checked without the file:

```bash
gh attestation verify oci://ghcr.io/cloudhal-dev/evapod:0.0.1 -R cloudhal-dev/evapod
```
