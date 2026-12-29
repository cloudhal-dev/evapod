# In containers

For a server on which everything else runs in containers too. Without that, [the service](service.md) is simpler, and it shuts evapod
in better than Docker does by itself. **There is no release yet, so there is no image to fetch.**

The image is `ghcr.io/cloudhal-dev/evapod`. `0.1.0` is one version and never changes; `0.1` gets the repairs. There is no `latest`,
because a new minor version can need a hand. It holds evapod and Debian's C library, no shell, and not `cloudflared`: for the engine
`cloudflare`, use the service.

## The gateway

Make a folder `gateway` with `gateway.toml` from the [README](../README.md#setting-up-a-site) in it, and next to it a file `compose.yaml`.
`user` is who owns the folder: `id -u` and `id -g` say it. evapod needs no root, also for port 443.

```yaml
services:
  gateway:
    image: ghcr.io/cloudhal-dev/evapod:0.1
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
    image: ghcr.io/cloudhal-dev/evapod:0.1
    command: run my-agent/agent.toml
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
  address. Then the limits for one visitor count for all of them together, and your web server sees a wrong address. Give the network
  IPv6 (`enable_ipv6: true`), or have no `AAAA` record. Over IPv4 the right address arrives.
- **Being told when something is wrong:** the line for cron in [service.md](service.md#being-told-when-something-is-wrong) works with
  `docker compose -f /path/to/compose.yaml exec -T evapod evapod status my-agent/agent.toml`.
- **What to keep a copy of** is the same: the folder with the keys.
- An update is `docker compose pull` and `docker compose up -d`. It cuts the connections, as a restart does.

`lab/container.sh <image>` tries all of this but the certificate authority. We tried it with Docker on Linux only, not with Podman or
Kubernetes.

## Checking the image

Docker believes the registry, and the registry believes our GitHub account. Our own signature is on a file of the release, with the same
image in it. So fetch `evapod-0.1.0-container.tar`, `SHA256SUMS` and `SHA256SUMS.sig` from the release and [check the
file](releasing.md#checking-a-release). Then read the image's digest out of it:

```bash
tar -xOf evapod-0.1.0-container.tar index.json
```

Write that digest into `compose.yaml` instead of the version, and Docker runs this image and no other:

```yaml
    image: ghcr.io/cloudhal-dev/evapod@sha256:...
```

GitHub's attestation can be checked without the file:

```bash
gh attestation verify oci://ghcr.io/cloudhal-dev/evapod:0.1.0 -R cloudhal-dev/evapod
```
