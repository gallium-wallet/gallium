#!/usr/bin/env python3
"""Turn a CSV file into an address list for Gallium.

    python3 csv-to-list.py addresses.csv [my-list.db] --title "My list"
        [--color red] [--warn] [--about TEXT]

Needs only Python 3.8+ and listfile.py beside it; uses no network.

The CSV (commas, semicolons or tabs) has a first line with the columns'
names: "address", and if you like "name" (shown on the address) and "note".
Without such a line the columns are taken in that order. Other columns are
left out. A line whose address is not a valid Bitcoin address is skipped and
named.
"""
import argparse
import csv
import os
import sqlite3
import sys

from listfile import COLORS, bitcoin_address, write_list

NAMES = {"address": ("address", "addr", "bitcoin address", "btc address"),
         "name": ("name", "entity", "label", "owner"),
         "note": ("note", "notes", "comment", "description")}


def read(path):
    """(rows, skipped): (address, name, note), and the lines left out."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        first = f.readline()
        f.seek(0)
        lines = [(r.line_num, row) for r in [csv.reader(f, delimiter=max(",;\t", key=first.count))] for row in r]
    at = {"address": 0, "name": 1, "note": 2}
    if lines:
        head = [c.strip().lower() for c in lines[0][1]]
        if any(c in NAMES["address"] for c in head):
            at = {k: next((head.index(n) for n in names if n in head), None) for k, names in NAMES.items()}
            lines = lines[1:]
    rows, skipped = [], []
    for number, line in lines:
        cell = {k: " ".join(line[i].split()) if i is not None and i < len(line) else "" for k, i in at.items()}
        if not any(line):
            continue
        address = bitcoin_address(cell["address"])
        if address:
            rows.append((address, cell["name"], cell["note"]))
        else:
            skipped.append((number, cell["address"]))
    return rows, skipped


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("csv", help="the CSV file (UTF-8)")
    p.add_argument("db", nargs="?", help="the list to write (default: the CSV's name with .db)")
    p.add_argument("--title", help="its name in Gallium (default: the file's name)")
    p.add_argument("--about", default="", help="what it is, in a sentence")
    p.add_argument("--color", choices=COLORS, default="grey", help="its colour, until you choose another in Settings")
    p.add_argument("--warn", action="store_true", help="warn about its addresses, until you turn that off in Settings")
    args = p.parse_args()
    out = args.db or os.path.splitext(args.csv)[0] + ".db"
    if not out.lower().endswith(".db"):
        p.error("the list's name must end in .db")
    try:
        rows, skipped = read(args.csv)
        for number, address in skipped[:20]:
            print("line %d skipped, not a Bitcoin address: %s" % (number, address[:100]), file=sys.stderr)
        if len(skipped) > 20:
            print("and %d more" % (len(skipped) - 20), file=sys.stderr)
        if not rows:
            print("error: no Bitcoin address in it; nothing written", file=sys.stderr)
            return 1
        title = args.title or os.path.splitext(os.path.basename(out))[0]
        n = write_list(out, rows, title, args.color, args.warn, args.about)
    except (OSError, UnicodeDecodeError, csv.Error, sqlite3.Error) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    print("%s: %d addresses, %d lines skipped" % (out, n, len(skipped)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
