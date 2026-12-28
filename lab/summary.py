#!/usr/bin/env python3
"""Turns the output of measure.sh into one row per figure: the median round and the range."""
import json, re, statistics, sys

rows = {}
for line in sys.stdin:
    found = re.match(r"\d+ (\w+) (\{.*)", line)
    if not found:
        continue
    way, data = found[1], json.loads(found[2])
    if data["scenario"] == "latency":
        for figure in ("p50", "p99"):
            name = f"{data['mode']} connection, {figure}, ms"
            rows.setdefault(name, {}).setdefault(way, []).append(data["ms"][figure])
    else:
        rows.setdefault(f"{data['scenario']}, MB/s", {}).setdefault(way, []).append(data["MB_per_s"])
for name, ways in rows.items():
    for way, values in ways.items():
        print(f"{name:34} {way:8} median {statistics.median(values):<9g} "
              f"range {min(values):g} to {max(values):g}  ({len(values)} rounds)")
