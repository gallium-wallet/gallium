"""What the scripts here share: Bitcoin addresses, and writing a list as
Gallium reads it (the format: crates/intel/src/lib.rs)."""
import hashlib
import os
import sqlite3
import time

COLORS = ("red", "orange", "yellow", "blue", "purple", "pink", "grey")

B58 = {c: i for i, c in enumerate("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")}
BECH = {c: i for i, c in enumerate("qpzry9x8gf2tvdw0s3jn54khce6mua7l")}


def b58decode(s, alphabet=B58):
    n = 0
    try:
        for c in s:
            n = n * 58 + alphabet[c]
    except KeyError:
        return None
    zero = next(iter(alphabet))
    return b"\0" * (len(s) - len(s.lstrip(zero))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def b58check(s, alphabet=B58):
    """The payload with its version byte(s), or None."""
    if not 25 <= len(s) <= 40:
        return None
    b = b58decode(s, alphabet)
    if b is None or len(b) < 5:
        return None
    if hashlib.sha256(hashlib.sha256(b[:-4]).digest()).digest()[:4] != b[-4:]:
        return None
    return b[:-4]


def segwit(s, hrp):
    if s != s.lower() and s != s.upper():
        return None
    s = s.lower()
    if not s.startswith(hrp + "1") or not 14 <= len(s) <= 90:
        return None
    try:
        data = [BECH[c] for c in s[len(hrp) + 1:]]
    except KeyError:
        return None
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if top >> i & 1:
                chk ^= g
    return s if data[0] <= 16 and chk == (1 if data[0] == 0 else 0x2BC830A3) else None


def bitcoin_address(s):
    """A Bitcoin address, of a test network too, as Gallium writes it; or None."""
    b = b58check(s)
    if b and len(b) == 21 and b[0] in (0x00, 0x05, 0x6F, 0xC4):
        return s
    return segwit(s, "bc") or segwit(s, "tb") or segwit(s, "bcrt")


def write_list(path, rows, title, color="grey", warn=False, about="", source="", license="", made=""):
    """Writes the list; rows: (address, name, note), checked before. Several
    names of one address are joined. Returns the number of addresses."""
    if color not in COLORS:
        raise ValueError("no such colour: " + color)
    found = {}
    for address, name, note in rows:
        names, notes = found.setdefault(address, ([], []))
        for to, value in ((names, name), (notes, note)):
            if value and value not in to:
                to.append(value)
    info = {"title": title, "about": about, "source": source, "license": license,
            "made": made or time.strftime("%Y-%m-%d", time.gmtime()), "color": color, "warn": "1" if warn else "0"}
    part = path + ".part"
    if os.path.exists(part):
        os.remove(part)  # of a run that was interrupted
    try:
        db = sqlite3.connect(part)
        try:
            db.executescript("""
                PRAGMA journal_mode = OFF;
                PRAGMA synchronous = OFF;
                PRAGMA user_version = 1;
                CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE addresses (address TEXT PRIMARY KEY, name TEXT NOT NULL, note TEXT NOT NULL) WITHOUT ROWID;
            """)
            db.executemany("INSERT INTO info VALUES (?,?)", sorted((k, v) for k, v in info.items() if v))
            db.executemany("INSERT INTO addresses VALUES (?,?,?)",
                           ((a, " / ".join(found[a][0]), " / ".join(found[a][1])) for a in sorted(found)))
            db.commit()
        finally:
            db.close()
        os.replace(part, path)
    finally:
        if os.path.exists(part):
            os.remove(part)
    return len(found)
