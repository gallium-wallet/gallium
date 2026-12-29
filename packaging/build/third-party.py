"""Writes THIRD-PARTY.md, and what licenses/ lacks, from what cargo says
(third-party.sh).

Arguments: the file of `cargo metadata`, then one SYSTEM=FILE per `cargo
tree`, its lines "<depth><name> v<version> ...|<license>|<address>". Never
fails over a license: it only lists them.
"""

import json
import os
import re
import sys

LINE = re.compile(r"^(\d+)(\S+) v(\S+)([^|]*)\|([^|]*)\|(.*)$")
NAMED = re.compile(r"(un)?licen[sc]e|copying|copyright|notice", re.I)
CODE = re.compile(r"\.(rs|py|c|h|cpp|js|sh|toml|json|html|yml|yaml|svg|png|xml|slint)$", re.I)
HEAD = """# Open source projects used in Gallium

Made by `packaging/build/third-party.sh` from `Cargo.lock` and the crates' own manifests:
do not edit. It lists what is built into the released programs, with the
license and address each project states; each license links
to its texts in `licenses/`, as the project ships them or, where it ships none,
from its repository. Not listed: what is used only to
build or test Gallium, the compiler's own runtime, and what the system
brings. Under "Not Rust packages" is also what Gallium's own code takes from
others: word lists, and Trezor's message definitions, of which it has a
hand-written subset. Of `tangem-sdk-android`, `status-keycard`,
`keycard-shell` and Coldcard's firmware no code is built in, only facts of their
protocols are used.
"""
# Kept in vendor/, with no address in its manifest (see its VENDORED.md).
ADDRESS = {"trezor-thp": "https://github.com/trezor/trezor-firmware/tree/main/rust/trezor-thp"}
# What cargo does not know about.
OTHERS = [
    ("DejaVu Sans Mono (font)", "2.37", "[Bitstream Vera and Arev](crates/gui/ui/fonts/LICENSE-DejaVu.txt)", "https://dejavu-fonts.github.io"),
    # No code of it: the protocol facts hw-tangem uses.
    ("tangem-sdk-android", "00fd1a0", "MIT", "https://github.com/tangem/tangem-sdk-android/tree/00fd1a0171fc0f16d505f8272e9910613299f9f6"),
    # The same for hw-keycard: the card's applet, and two facts of the Shell.
    ("status-keycard", "4.0.1", "Apache-2.0", "https://github.com/keycard-tech/status-keycard/tree/37393a2cbe9a54352cc8d69e97fc7ea08a840625"),
    ("keycard-shell", "b7c6f25", "MIT", "https://github.com/keycard-tech/keycard-shell"),
    # The same for hw-coldcard.
    ("Coldcard firmware", "8ba875b", "MIT with the Commons Clause", "https://github.com/Coldcard/firmware"),
    # hw-trezor/src/proto.rs: a hand-written subset of common/protob.
    ("trezor-firmware, `common` (message definitions)", "not pinned", "[LGPL-3.0](licenses/trezor-firmware-common.txt)", "https://github.com/trezor/trezor-firmware/tree/main/common"),
    # signer/data/slip39-words.txt; slip39-vectors.json is used by tests only.
    ("python-shamir-mnemonic (SLIP-39 word list, test vectors)", "not pinned", "[MIT](licenses/python-shamir-mnemonic.txt)", "https://github.com/trezor/python-shamir-mnemonic"),
    # core/data/electrum-old-words.txt.
    ("Electrum (word list of its old seeds)", "not pinned", "[MIT](licenses/electrum.txt)", "https://github.com/spesmilo/electrum"),
    ("Rust's standard library", "the compiler's", "[MIT OR Apache-2.0](licenses/rust-standard-library.txt)", "https://github.com/rust-lang/rust"),
]


def read(path, system, found):
    parents = {}
    for line in open(path, encoding="utf-8"):
        m = LINE.match(line.strip())
        if not m:
            if line.strip():
                sys.exit(f"third-party: not understood: {line!r}")
            continue
        depth, name, version, _, license_, address = m.groups()
        depth = int(depth)
        parents[depth] = name
        if name.startswith("gallium-"):
            continue
        p = found.setdefault((name, version), {"systems": set(), "direct": False})
        p["systems"].add(system)
        p["direct"] |= parents.get(depth - 1, "").startswith("gallium-")
        p["license"] = re.sub(r"\s*/\s*", " OR ", license_).strip() or "not stated"
        p["address"] = ADDRESS.get(name) or address.replace("(*)", "").strip() or f"https://crates.io/crates/{name}"


def texts(folder):
    """The license files a project ships, its bundled code's too: (path, text)."""
    out = []
    for top, dirs, files in os.walk(folder):
        dirs.sort()
        for f in sorted(files):
            path = os.path.join(top, f)
            named = NAMED.match(f) or os.path.basename(top).lower() == "licenses"
            if named and not CODE.search(f) and os.path.isfile(path):
                text = open(path, encoding="utf-8", errors="replace").read()
                text = "\n".join(l.rstrip() for l in text.splitlines()).strip()
                if text:
                    out.append((os.path.relpath(path, folder), text))
    return out


def collect(found, metadata):
    """Adds licenses/<project>.txt where it is missing and the project ships a
    text. Returns the projects still without one."""
    folders = {(p["name"], p["version"]): os.path.dirname(p["manifest_path"]) for p in metadata["packages"]}
    os.makedirs("licenses", exist_ok=True)
    by_name = {}
    for name, version in sorted(found):
        parts = by_name.setdefault(name, [])
        for path, text in texts(folders[(name, version)]):
            if text not in (t for _, t in parts):
                parts.append((f"{name} {version}: {path}", text))
    for name, parts in by_name.items():
        if parts and not os.path.exists(f"licenses/{name}.txt"):
            with open(f"licenses/{name}.txt", "w", encoding="utf-8") as out:
                out.write("\n\n".join(f"==== {t} ====\n\n{x}" for t, x in parts) + "\n")
    return [n for n in by_name if not os.path.exists(f"licenses/{n}.txt")]


def linked(name, license_):
    if "](" in license_ or not os.path.exists(f"licenses/{name}.txt"):
        return license_
    return f"[{license_}](licenses/{name}.txt)"


def table(rows, systems):
    out = ["| Project | Version | License | Built in on | Address |", "|---|---|---|---|---|"]
    for (name, version), p in rows:
        on = "all" if p["systems"] == set(systems) else ", ".join(s for s in systems if s in p["systems"])
        out.append(f"| {name} | {version} | {linked(name, p['license'])} | {on} | {p['address']} |")
    return "\n".join(out)


def main():
    found, systems = {}, []
    for arg in sys.argv[2:]:
        system, path = arg.split("=", 1)
        if system not in systems:
            systems.append(system)
        read(path, system, found)
    without = collect(found, json.load(open(sys.argv[1], encoding="utf-8")))
    if without:
        print(f"no license text shipped by {len(without)}: {' '.join(without)}", file=sys.stderr)
    rows = sorted(found.items())
    direct = [r for r in rows if r[1]["direct"]]
    rest = [r for r in rows if not r[1]["direct"]]
    others = [((n, v), {"systems": set(systems), "license": l, "address": a}) for n, v, l, a in OTHERS]
    counts = {}
    for _, p in rows:
        counts[p["license"]] = counts.get(p["license"], 0) + 1
    licenses = "\n".join(f"| {l} | {n} |" for l, n in sorted(counts.items(), key=lambda c: (-c[1], c[0])))
    print(HEAD)
    print(f"## Used directly ({len(direct)})\n\n{table(direct, systems)}\n")
    print(f"## Not Rust packages\n\n{table(others, systems)}\n")
    print(f"## Brought along by those ({len(rest)})\n\n{table(rest, systems)}\n")
    print(f"## Licenses of the Rust packages\n\n| License | Packages |\n|---|---|\n{licenses}")


main()
