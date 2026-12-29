# What lab/linux-distance.sh and lab/week.sh run in. The programs come from the machine.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ethtool && rm -rf /var/lib/apt/lists/*
