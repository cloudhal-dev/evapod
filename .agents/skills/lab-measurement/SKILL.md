---
name: lab-measurement
description: Tries or measures evapod with the scripts in lab/ on one machine, and writes the result down honestly. Use it before any claim about speed, memory, limits, failover or recovery.
---

# Trying and measuring

The scripts in `lab/` start a gateway, an agent and a web server on 127.0.0.1. The second line of each says which question it
answers. They use fixed ports, so run one at a time.

```bash
cargo build --release -p evapod -p evapod-lab
bash lab/function.sh
RUN=$(mktemp -d)/lab bash lab/standby.sh      # RUN is where keys, certificates and logs go

cargo build -p evapod -p evapod-lab           # quicker, for behaviour and never for numbers
BIN=$PWD/target/debug bash lab/join.sh
```

- `commands.sh` runs `function.sh`, `join.sh` and `page.sh`, and shows the logs when one fails. CI does it for each pull request.
- `hosts.sh`, `recovery.sh`, `standby.sh` and `function.sh` with `refused` or `dropped` need a Mac, and say so elsewhere.
- Loopback says nothing about distance, lost packets or a real network. `lab/linux-distance.sh` adds them, and needs Docker on
  Linux. What works on loopback is not yet proven over the internet.
- Compare with the state before the change, on the same machine, in turns, at least three times. Name the spread.
- Look at the measuring tool first when a number surprises. One of ours gave up after half a second and called slow answers an
  outage.
- Memory of a process: `VmRSS` on Linux, `footprint` on macOS. Give it after the load has ended too.
- Write down: date, commit, script with its arguments, kind of machine and system, result, and what was not tried. Results go into
  a file in `docs/`, without names or addresses of the machines.
