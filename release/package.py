"""Packs a built evapod for one target into dist/, with the licences of everything in it.

The same input always gives the same bytes: no times, no names of users, a fixed order.
"""

import gzip
import io
import json
import os
import subprocess
import sys
import tarfile

LICENCE_FILES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and
to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of
the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
IN THE SOFTWARE.
"""


def packages(target):
    """evapod itself, and everything that is linked into it."""
    command = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    metadata = json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout)
    by_id = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    (evapod,) = (package for package in metadata["packages"] if package["name"] == "evapod")
    found, todo = set(), [evapod["id"]]
    while todo:
        one = todo.pop()
        if one in found:
            continue
        found.add(one)
        for needed in nodes[one]["deps"]:
            if any(kind["kind"] is None for kind in needed["dep_kinds"]):
                todo.append(needed["pkg"])
    linked = sorted((by_id[one] for one in found), key=lambda package: (package["name"], package["version"]))
    return evapod, [package for package in linked if package["source"]]


def licences(package):
    folder = os.path.dirname(package["manifest_path"])
    texts = []
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if name.upper().startswith(LICENCE_FILES) and os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as file:
                texts.append(file.read().strip() + "\n")
    if texts:
        return texts
    licence = package["license"] or ""
    if "Apache-2.0" in licence.replace("/", " OR ").split(" OR "):
        return ["Used under the Apache License 2.0; the text is in the file LICENSE.\n"]
    if licence == "MIT":
        holders = ", ".join(package["authors"]) or f"the authors of {package['name']}"
        return [f"Copyright (c) {holders}\n\n{MIT}"]
    sys.exit(f"{package['name']} is under {licence!r} and brings no text of it; add it to release/package.py")


def notices(linked):
    """Every text once, with the names of all that use it."""
    users = {}
    for package in linked:
        for text in licences(package):
            users.setdefault(text, []).append(f"{package['name']} {package['version']} ({package['license']})")
    parts = ["evapod contains the work of others, under these licences. Those of Rust's own library are in COPYRIGHT-library.html.\n"]
    for text, names in users.items():
        parts.append("=" * 80 + "\n" + "\n".join(names) + "\n" + "-" * 80 + "\n" + text)
    return "\n".join(parts).encode()


def main():
    target = sys.argv[1]
    evapod, linked = packages(target)
    name = f"evapod-{evapod['version']}-{target}"
    contents = {"THIRD-PARTY-LICENSES": (notices(linked), 0o644)}
    for path, mode in ((f"target/{target}/release/evapod", 0o755), ("LICENSE", 0o644), ("README.md", 0o644)):
        with open(path, "rb") as file:
            contents[os.path.basename(path)] = (file.read(), mode)
    # Rust's own library is linked in as well, and is no package that cargo knows.
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    with open(f"{sysroot}/share/doc/rust/COPYRIGHT-library.html", "rb") as file:
        contents["COPYRIGHT-library.html"] = (file.read(), 0o644)
    for service in sorted(name for name in os.listdir("service") if name.endswith((".service", ".plist"))):
        with open(f"service/{service}", "rb") as file:
            contents[f"service/{service}"] = (file.read(), 0o644)
    os.makedirs("dist", exist_ok=True)
    with open(f"dist/{name}.tar.gz", "wb") as file:
        with gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as packed:
            with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for inside, (data, mode) in sorted(contents.items()):
                    entry = tarfile.TarInfo(f"{name}/{inside}")
                    entry.size, entry.mode = len(data), mode
                    archive.addfile(entry, io.BytesIO(data))
    print(f"dist/{name}.tar.gz, with the licences of {len(linked)} packages")


main()
