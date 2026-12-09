#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write THIRD-PARTY-NOTICES.txt: the Rust libraries compiled into the app on any of its systems, each with its
licence and the licence and notice files its package carries. MIT, BSD, ISC and Apache-2.0 ask for these to go
with a program that contains the library; the packages ship this file.

    python3 scripts/third-party-notices.py            write the file
    python3 scripts/third-party-notices.py --check    fail if the file isn't what would be written (task test)

Run from the repository root after a change to the dependencies. Reads the packages cargo has downloaded
(`cargo fetch` gets them all) and nothing from the network.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

OUT = pathlib.Path("THIRD-PARTY-NOTICES.txt")
APP = "gatelinkvpn"
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-gnullvm",
]
# file names that hold licence terms or notices, as their lower-case start
NAMES = ("license", "licence", "copying", "notice", "unlicense", "copyright")
SKIP_SUFFIX = (".rs", ".toml", ".json", ".yml", ".yaml", ".png", ".svg", ".sh", ".py", ".html")


def metadata(target):
    out = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    )
    return json.loads(out)


def linked(meta):
    """Ids of the packages compiled into the app: what it reaches through normal dependencies (not build
    scripts' or tests')."""
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    start = next(p["id"] for p in meta["packages"] if p["name"] == APP)
    seen, todo = set(), [start]
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for dep in nodes[i]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    return seen


def licence_files(package):
    root = pathlib.Path(package["manifest_path"]).parent
    found = []
    for f in sorted(root.iterdir()):
        low = f.name.lower()
        if f.is_file() and low.startswith(NAMES) and not low.endswith(SKIP_SUFFIX):
            text = f.read_text(errors="replace").replace("\r\n", "\n").strip("\n")
            text = "\n".join(line.rstrip() for line in text.split("\n"))
            if text:
                found.append((f.name, text))
    return found


def build():
    packages = {}
    for target in TARGETS:
        meta = metadata(target)
        ours = set(meta["workspace_members"])
        ids = linked(meta) - ours
        for p in meta["packages"]:
            if p["id"] in ids:
                packages[(p["name"], p["version"])] = p
    texts = {}  # hash -> (text, [(crate, file name)])
    lines = [
        "Third-party notices",
        "===================",
        "",
        "GateLink VPN contains the Rust libraries listed below, each under the licence named with it. Where a",
        "library offers a choice of licences, it is used under one that is compatible with the GNU General Public",
        "License version 3. The licence and notice files of the libraries follow the list; identical texts are",
        "printed once. Written by scripts/third-party-notices.py from Cargo.lock.",
        "",
        "The other parts of the packages (strongSwan, OpenSSL, Wintun, the fonts) are named in NOTICE.md.",
        "",
        "Libraries",
        "---------",
        "",
    ]
    missing = []
    for (name, version), p in sorted(packages.items()):
        crate = f"{name} {version}"
        licence = p.get("license") or f"see {p.get('license_file')}"
        lines.append(f"{crate}: {licence}")
        where = p.get("repository") or p.get("homepage")
        if where:
            lines.append(f"    {where}")
        authors = [a for a in p.get("authors") or [] if a]
        files = licence_files(p)
        if not files:
            missing.append(crate)
            if authors:
                lines.append(f"    Copyright: {'; '.join(authors)}")
            lines.append("    (its package carries no licence file; the terms are those of the licence named)")
        for fname, text in files:
            h = hashlib.sha256(text.encode()).hexdigest()
            texts.setdefault(h, (text, []))[1].append((crate, fname))
    lines += ["", "", "Licence and notice files", "------------------------"]
    # most shared first, then by first user: a stable order
    for text, users in sorted(texts.values(), key=lambda t: (-len(t[1]), t[1][0])):
        lines += ["", "=" * 100]
        lines += [f"{crate} ({fname})" for crate, fname in users]
        lines += ["=" * 100, "", text, ""]
    return "\n".join(lines) + "\n", len(packages), missing


def main():
    text, count, missing = build()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit(f"{OUT} is out of date: python3 scripts/third-party-notices.py")
        print(f"{OUT}: up to date ({count} libraries)")
        return
    OUT.write_text(text)
    print(f"{OUT}: {count} libraries, {len(text) // 1024} kB, {len(missing)} without a licence file")
    for m in missing:
        print(f"  no licence file: {m}")


if __name__ == "__main__":
    main()
