#!/usr/bin/env python3
"""Download public lists of known addresses from their sources.

    python3 fetch-lists.py --lists FOLDER [--skip ID]
    python3 fetch-lists.py [lists.db] [--jsonl FILE] [--raw FOLDER] [--skip ID]

The first writes the lists for Gallium (INTELLIGENCE.md), a file each, with
their Bitcoin addresses only; --from lists.db takes them from such a file
instead of downloading. The second writes everything into one SQLite file.

Needs only Python 3.8+ and listfile.py beside it. Sources (IDs):

    ofac-sls            OFAC SDN list (US Treasury)
    uk-fcdo             UK Sanctions List (FCDO)
    il-nbctf            Israel's NBCTF crypto seizure orders, through
                        OpenSanctions: CC BY-NC 4.0, non-commercial use only
    wallet-attribution  exchanges, services, pools, ...
    ofac-sdn            0xB10C's nightly extract of OFAC's Bitcoin addresses:
                        only those not yet in ofac-sls

Tables of the one file:

    addresses  address, chain, source, entity, label, category, confidence,
               origin, origin_url, asset, entry_id
    entries    id, source, name, type, listed, until, programs, url, details
               (programs: JSON array; details: JSON, all else the list gives)
    ties       entry_id, other_id, relation: entry_id is <relation> other_id,
               e.g. "Owned or Controlled By"
    sources    id, url, sha256, retrieved_at (Unix time), addresses, skipped

Looking an address up (an address can have several rows):

    SELECT * FROM addresses WHERE address = ?

Write 0x... and bc1.../ltc1... addresses in lower case, the others as they
are. TON addresses are stored in their "EQ..." form; Bitcoin Cash's as the
list gives them, the new form with its "bitcoincash:" prefix.

A new file replaces the old one only when every source succeeded; until
then, and if anything fails, the old one stays as it was.
"""
import argparse
import base64
import binascii
import gzip
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

from listfile import BECH, b58check, b58decode, segwit, write_list

OFAC = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_ENHANCED.ZIP"
OFAC_ENTRY = "https://sanctionssearch.ofac.treas.gov/Details.aspx?id=%s"
UK = "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.xml"
UK_HOME = "https://www.gov.uk/government/publications/the-uk-sanctions-list"
IL_INDEX = "https://data.opensanctions.org/datasets/latest/il_mod_crypto/index.json"
WALLETS = "https://raw.githubusercontent.com/prettydeath/wallet-attribution/main/data/_all.json.gz"
XB10C = "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_XBT.json"

MAX_DOWNLOAD = 256 << 20
MAX_DATA = 2 << 30  # after decompression


# ---- Addresses ----

B58_XRP = {c: i for i, c in enumerate("rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz")}


def cashaddr(s):
    s = s.lower()
    if s.startswith("bitcoincash:"):
        s = s[12:]
    if len(s) != 42 or s[0] not in "qp":
        return None
    try:
        data = [BECH[c] for c in s]
    except KeyError:
        return None
    chk = 1
    for v in [ord(c) & 31 for c in "bitcoincash"] + [0] + data:
        top = chk >> 35
        chk = (chk & 0x07FFFFFFFF) << 5 ^ v
        for i, g in enumerate((0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)):
            if top >> i & 1:
                chk ^= g
    return "bitcoincash:" + s if chk == 1 else None


def ton(s):
    """Any form of a TON address as its "EQ..." one (bounceable, URL-safe)."""
    if re.fullmatch(r"(-1|0):[0-9a-fA-F]{64}", s):
        workchain, account = s.split(":")
        b = bytes([0x11, int(workchain) & 0xFF]) + bytes.fromhex(account)
        return base64.urlsafe_b64encode(b + binascii.crc_hqx(b, 0).to_bytes(2, "big")).decode()
    if not re.fullmatch(r"[A-Za-z0-9_+/-]{48}", s):
        return None
    b = base64.b64decode(s.replace("-", "+").replace("_", "/"))
    ok = b[0] & 0x7F in (0x11, 0x51) and binascii.crc_hqx(b[:34], 0) == int.from_bytes(b[34:], "big")
    return ton("%d:%s" % (0 if b[1] == 0 else -1, b[2:34].hex())) if ok and b[1] in (0, 0xFF) else None


VERSIONS = {"btc": (0x00, 0x05), "ltc": (0x30, 0x32, 0x05), "bch": (0x00, 0x05), "doge": (0x1E, 0x16),
            "dash": (0x4C, 0x10), "trx": (0x41,)}
EVM = {"eth", "bsc", "polygon"}
KNOWN = set(VERSIONS) | EVM | {"zec", "xrp", "ton", "sol"}


def key(chain, s):
    """The address in the form it's stored in, or None: not one of chain's."""
    if chain in EVM:
        s = s.lower()
        return s if re.fullmatch(r"0x[0-9a-f]{40}", s) else None
    if chain in VERSIONS:
        b = b58check(s)
        if b and len(b) == 21 and b[0] in VERSIONS[chain]:
            return s
        if chain in ("btc", "ltc"):
            return segwit(s, {"btc": "bc", "ltc": "ltc"}[chain])
        return cashaddr(s) if chain == "bch" else None
    if chain == "zec":
        b = b58check(s)
        return s if b and len(b) == 22 and b[:2] in (b"\x1c\xb8", b"\x1c\xbd") else None
    if chain == "xrp":
        b = b58check(s, B58_XRP)
        return s if b and len(b) == 21 and b[0] == 0 else None
    if chain == "ton":
        return ton(s)
    if chain == "sol":
        b = b58decode(s) if 32 <= len(s) <= 44 else None
        return s if b and len(b) == 32 else None
    return None


# The chains a currency's addresses can be on. Tokens, and networks sharing
# Ethereum's addresses, are stored as the chain they're addresses of.
SYMBOLS = {
    "XBT": ("btc",), "BTC": ("btc",), "LTC": ("ltc",), "BCH": ("bch",), "DASH": ("dash",), "DOGE": ("doge",),
    "ZEC": ("zec",), "XRP": ("xrp",), "ETH": ("eth",), "TRX": ("trx",), "TON": ("ton",), "SOL": ("sol",),
    "USDT": ("trx", "eth", "btc"), "USDC": ("eth", "trx", "sol"), "ETC": ("eth",), "BSC": ("eth",),
    "ARB": ("eth",), "BNB": ("eth",),
}


def place(symbol, s, guess=False):
    """(chain, address) of an address of a currency. guess: try the chains
    whose addresses carry a checksum too, whatever the currency."""
    for chain in SYMBOLS.get(symbol.upper(), ()) + (("btc", "eth", "trx", "ltc") if guess else ()):
        k = key(chain, s)
        if k:
            return chain, k
    return None


# ---- Downloading ----

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise ValueError("redirect to a non-https address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


opener = urllib.request.build_opener(HTTPSOnly)


def download(url, path):
    """Saves url at path; returns its SHA-256."""
    if not url.startswith("https://"):
        raise ValueError("not https: " + url)
    digest, size = hashlib.sha256(), 0
    req = urllib.request.Request(url, headers={"User-Agent": "fetch-lists"})
    with opener.open(req, timeout=120) as res, open(path, "wb") as f:
        length = res.headers.get("Content-Length")
        while True:
            chunk = res.read(1 << 16)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_DOWNLOAD:
                raise ValueError("download too large")
            digest.update(chunk)
            f.write(chunk)
    if length and int(length) != size:
        raise ValueError("incomplete download: %d of %s bytes" % (size, length))
    return digest.hexdigest()


def il_url(folder):
    """The dataset's index names the current data file."""
    path = os.path.join(folder, "il-index.json")
    download(IL_INDEX, path)
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    for r in index.get("resources", []):
        if r.get("name") == "entities.ftm.json":
            if urllib.parse.urlsplit(r["url"]).hostname != "data.opensanctions.org":
                raise ValueError("the index points to another host")
            return r["url"]
    raise ValueError("the index names no entities.ftm.json")


# ---- Reading ----

CONTROL = re.compile("[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def clean(s):
    return CONTROL.sub("", " ".join(str(s or "").split()))


def web(u):
    """u if it's a web address (it may end up as a link), else ''."""
    return u if re.match(r"https?://[^/]", u) else ""


def local(el):
    return el.tag.rsplit("}", 1)[-1]


def tree(el):
    """An XML element as plain data: text, or a dict of its children."""
    if not len(el):
        return clean(el.text)
    out = {}
    for c in el:
        v = tree(c)
        if v in ("", {}, []):
            continue
        name = local(c)
        if name not in out:
            out[name] = v
        elif isinstance(out[name], list):
            out[name].append(v)
        else:
            out[name] = [out[name], v]
    return out


def strip_ns(el):
    for x in el.iter():
        x.tag = local(x)
    return el


class Store:
    """What the sources put in the database."""

    def __init__(self, db):
        self.db = db
        self.source = ""
        self.skipped = 0

    def address(self, chain, address, entity="", label="", category="", confidence="", origin="", url="", asset="", entry=None):
        if re.fullmatch(r"0x[0-9a-fA-F]+", address):
            address = address.lower()  # on every network: the case is at most a checksum
        self.db.execute("INSERT INTO loading VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (address, chain, self.source, clean(entity), clean(label), clean(category), clean(confidence),
                         clean(origin), web(clean(url)), clean(asset), entry))

    def entry(self, id, name, type="", listed="", until="", programs=(), url="", details=None):
        self.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,?,?,?,?)",
                        (id, self.source, clean(name), type, listed, until, json.dumps(list(programs), ensure_ascii=False),
                         web(url), json.dumps(details or {}, ensure_ascii=False)))

    def tie(self, a, b, relation):
        self.db.execute("INSERT OR IGNORE INTO ties VALUES (?,?,?)", (a, b, relation))


def ofac_entry(e):
    """What's kept of an OFAC entity: (columns, details, addresses, ties)."""
    texts = lambda path: list(dict.fromkeys(filter(None, (clean(x.text) for x in e.findall(path)))))
    name, aliases = "", []
    for n in e.findall("names/name"):
        main = n.findtext("isPrimary") == "true"
        for t in n.findall("translations/translation"):
            full = clean(t.findtext("formattedFullName"))
            if main and t.findtext("isPrimary") == "true" and not name:
                name = full
            elif full:
                a = {"name": full, "kind": clean(n.findtext("aliasType")), "script": clean(t.findtext("script"))}
                if n.findtext("isLowQuality") == "true":
                    a["weak"] = True
                aliases.append({k: v for k, v in a.items() if v})
    places = []
    for a in e.findall("addresses/address"):
        forms = [", ".join(filter(None, (clean(p.findtext("value")) for p in t.findall("addressParts/addressPart"))))
                 for t in a.findall("translations/translation")]
        places.append(", ".join(filter(None, [" / ".join(filter(None, forms)), clean(a.findtext("country"))])))
    features, coins = [], []
    for f in e.findall("features/feature"):
        typ, value = clean(f.findtext("type")), clean(f.findtext("value"))
        if typ.startswith("Digital Currency Address - "):
            coins.append((typ.split(" - ", 1)[1].strip(), value))
            continue
        ft = {"type": typ.rstrip(":"), "value": value, "reliability": clean(f.findtext("reliability")), "comments": clean(f.findtext("comments"))}
        if value or ft["comments"]:
            features.append({k: v for k, v in ft.items() if v})
    ties = [(r.find("relatedEntity").get("entityId"), clean(r.findtext("type")))
            for r in e.findall("relationships/relationship") if r.find("relatedEntity") is not None]
    dates = sorted(filter(None, (l.get("datePublished") for l in e.findall("sanctionsLists/sanctionsList"))))
    details = {"title": clean(e.findtext("generalInfo/title")), "remarks": clean(e.findtext("generalInfo/remarks")),
               "lists": texts("sanctionsLists/sanctionsList"), "sanctions": texts("sanctionsTypes/sanctionsType"),
               "authorities": texts("legalAuthorities/legalAuthority"), "aliases": aliases, "addresses": list(filter(None, places)),
               "features": features, "documents": [tree(d) for d in e.findall("identityDocuments/identityDocument")]}
    row = {"name": name, "type": clean(e.findtext("generalInfo/entityType")), "listed": dates[0][:10] if dates else "",
           "programs": texts("sanctionsPrograms/sanctionsProgram"), "details": {k: v for k, v in details.items() if v}}
    return row, coins, ties


def read_ofac(path, st):
    entries, coins, ties = {}, {}, []
    with zipfile.ZipFile(path) as z:
        info = next((i for i in z.infolist() if i.filename.upper() == "SDN_ENHANCED.XML"), None)
        if info is None:
            raise ValueError("no SDN_ENHANCED.XML in the zip")
        if info.file_size > MAX_DATA:
            raise ValueError("SDN_ENHANCED.XML too large")
        with z.open(info) as f:
            for _, el in ET.iterparse(f):
                if local(el) != "entity":
                    continue
                id = el.get("id")
                entries[id], found, tied = ofac_entry(strip_ns(el))
                if found:
                    coins[id] = found
                ties += [(id, other, rel) for other, rel in tied if other and other != id and rel]
                el.clear()
    # The entries with addresses, and those tied to them.
    ties = [t for t in ties if (t[0] in coins or t[1] in coins) and t[0] in entries and t[1] in entries]
    need = dict.fromkeys(list(coins) + [x for t in ties for x in t[:2]])
    for id in need:
        st.entry("ofac:" + id, url=OFAC_ENTRY % id, **entries[id])
    for a, b, rel in ties:
        st.tie("ofac:" + a, "ofac:" + b, rel)
    for id, found in coins.items():
        for symbol, s in found:
            if not s:
                st.skipped += 1
                continue
            # A currency not known here (XMR, ...): kept as the list has it.
            # One it knows with another chain's address (a Tron one given as
            # XBT): that chain's.
            chain, addr = place(symbol, s, guess=symbol.upper() in SYMBOLS) or (symbol.lower(), s)
            if chain in KNOWN and key(chain, addr) is None:
                st.skipped += 1
                continue
            st.address(chain, addr, entries[id]["name"], "OFAC SDN", "sanctioned", "high", "ofac-sls", OFAC_ENTRY % id, symbol, "ofac:" + id)


# The UK list has no field for currency addresses: they're in the text, with
# the currency before them ("ETH: 0x...").
UK_WORD = re.compile(r"(?:\b([A-Z]{2,5})\s*:?\s+)?\b((?:0x)?[A-Za-z0-9]{25,90})\b", re.A)


def uk_date(s):
    m = re.fullmatch(r"(\d\d)/(\d\d)/(\d{4})", s)
    return "%s-%s-%s" % (m[3], m[2], m[1]) if m else s


def read_uk(path, st):
    first, seen = True, 0
    for event, el in ET.iterparse(path, events=("start", "end")):
        if first:
            first = False
            if local(el) != "Designations":
                raise ValueError("the list's format changed: root " + local(el))
        if event != "end" or local(el) != "Designation":
            continue
        d = strip_ns(el)
        ref = clean(d.findtext("UniqueID"))
        if not ref or d.find("Names") is None:
            raise ValueError("the list's format changed: a designation without UniqueID or Names")
        seen += 1
        found = {}
        for m in UK_WORD.finditer((d.findtext("OtherInformation") or "") + "\n" + (d.findtext("UKStatementofReasons") or "")):
            symbol, word = m[1] or "", m[2]
            if not re.search(r"\d", word):
                continue
            at = place(symbol, word, guess=True)
            if at:
                found.setdefault(at, symbol)
            elif symbol:
                st.skipped += 1
        if found:
            names = [(n.findtext("NameType") == "Primary Name",
                      clean(" ".join(filter(None, (n.findtext("Name%d" % i) for i in range(1, 7)))))) for n in d.find("Names")]
            names = [n for n in names if n[1]]
            name = next((n for main, n in names if main), names[0][1] if names else "")
            st.entry("uk:" + ref, name, clean(d.findtext("IndividualEntityShip")), uk_date(clean(d.findtext("DateDesignated"))),
                     programs=filter(None, [clean(d.findtext("RegimeName"))]), url=UK_HOME, details=tree(d))
            for (chain, addr), symbol in found.items():
                st.address(chain, addr, name, "UK Sanctions List", "sanctioned", "high", "uk-fcdo", UK_HOME, symbol, "uk:" + ref)
        el.clear()
    if not seen:
        raise ValueError("the list has no designations")


def read_il(path, st):
    by_id, wallets, orders = {}, [], {}
    with open(path, encoding="utf-8") as f:
        entities = [json.loads(line) for line in f if line.strip()]
    for e in entities:
        for id in [e["id"]] + e.get("referents", []):
            by_id[id] = e
        if e["schema"] == "CryptoWallet":
            wallets.append(e)
    for e in entities:
        if e["schema"] == "Sanction":
            for id in e["properties"].get("entity", []):
                if id in by_id:
                    orders.setdefault(by_id[id]["id"], []).append(e["properties"])
    for w in wallets:
        p = w["properties"]
        s, symbol = (clean((p.get(k) or [""])[0]) for k in ("publicKey", "currency"))
        at = place(symbol, s, guess=True) if s else None
        if not at and s and symbol and symbol.upper() not in SYMBOLS:
            at = symbol.lower(), s
        if not at:
            st.skipped += 1  # mostly an exchange's account number, not an address
            continue
        mine = orders.get(w["id"], [])
        holders = [by_id[h] for h in p.get("holder", []) if h in by_id]
        name = holders[0]["caption"] if holders else ""
        kind = ("Individual" if holders[0]["schema"] == "Person" else "Entity") if holders else ""
        url = (p.get("sourceUrl") or [""])[0]
        st.entry("il:" + w["id"], name, kind, min((d[:10] for o in mine for d in o.get("startDate", [])), default=""),
                 max((d[:10] for o in mine for d in o.get("endDate", [])), default=""),
                 sorted({x for o in mine for x in o.get("authorityId", [])}), url,
                 {"orders": mine, "holders": [{"name": h["caption"], "schema": h["schema"], **h["properties"]} for h in holders]})
        st.address(at[0], at[1], name, "NBCTF (Israel)", "sanctioned", "high", "il-nbctf", url, symbol, "il:" + w["id"])


NETWORKS = {"bitcoin": "btc", "litecoin": "ltc", "bitcoin-cash": "bch", "bitcoincash": "bch", "dogecoin": "doge", "zcash": "zec",
            "ethereum": "eth", "binance-smart-chain": "bsc", "matic": "polygon", "ripple": "xrp", "tron": "trx",
            "toncoin": "ton", "the-open-network": "ton", "solana": "sol"}


def read_wallets(path, st):
    with gzip.open(path) as f:
        data = f.read(MAX_DATA + 1)
    if len(data) > MAX_DATA:
        raise ValueError("too large")
    for r in json.loads(data):
        network = clean(r.get("network")).lower()
        chain = NETWORKS.get(network, network)
        addr = clean(r.get("address"))
        if chain in KNOWN:
            addr = key(chain, addr)
        if not addr:
            st.skipped += 1
            continue
        st.address(chain, addr, r.get("entity"), r.get("label"), r.get("category"), r.get("confidence"), r.get("source"), r.get("source_url") or "")


def read_xb10c(path, st):
    with open(path, encoding="utf-8") as f:
        addrs = json.load(f)
    for s in addrs:
        addr = key("btc", s)
        if addr:
            st.address("btc", addr, "", "OFAC SDN", "sanctioned", "high", "ofac-sdn", "https://sanctionssearch.ofac.treas.gov/", "XBT")
        else:
            st.skipped += 1


SOURCES = [
    ("ofac-sls", lambda _: OFAC, "ofac-sdn-enhanced.zip", read_ofac),
    ("uk-fcdo", lambda _: UK, "uk-sanctions-list.xml", read_uk),
    ("il-nbctf", il_url, "il-nbctf.ftm.json", read_il),
    ("wallet-attribution", lambda _: WALLETS, "wallet-attribution.json.gz", read_wallets),
    ("ofac-sdn", lambda _: XB10C, "ofac-0xb10c-xbt.json", read_xb10c),
]

COLUMNS = """address TEXT NOT NULL, chain TEXT NOT NULL, source TEXT NOT NULL, entity TEXT NOT NULL, label TEXT NOT NULL,
  category TEXT NOT NULL, confidence TEXT NOT NULL, origin TEXT NOT NULL, origin_url TEXT NOT NULL, asset TEXT NOT NULL, entry_id TEXT"""

SCHEMA = """
PRAGMA journal_mode = OFF;
PRAGMA synchronous = OFF;
PRAGMA user_version = 1;
CREATE TEMP TABLE loading (%s);
CREATE TABLE addresses (%s);
CREATE TABLE entries (id TEXT PRIMARY KEY, source TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, listed TEXT NOT NULL,
  until TEXT NOT NULL, programs TEXT NOT NULL, url TEXT NOT NULL, details TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE ties (entry_id TEXT NOT NULL, other_id TEXT NOT NULL, relation TEXT NOT NULL,
  PRIMARY KEY (entry_id, other_id, relation)) WITHOUT ROWID;
CREATE TABLE sources (id TEXT PRIMARY KEY, url TEXT NOT NULL, sha256 TEXT NOT NULL, retrieved_at INTEGER NOT NULL,
  addresses INTEGER NOT NULL, skipped INTEGER NOT NULL) WITHOUT ROWID;
""" % (COLUMNS, COLUMNS)


def build(db, folder, skip):
    db.executescript(SCHEMA)
    st = Store(db)
    for id, url, name, read in SOURCES:
        if id in skip:
            continue
        print("%-20s" % id, end="", flush=True)
        try:
            u, path = url(folder), os.path.join(folder, name)
            sha, at = download(u, path), int(time.time())
            st.source, st.skipped = id, 0
            read(path, st)
            if id == "ofac-sdn":
                db.execute("""DELETE FROM loading WHERE source = 'ofac-sdn' AND address IN
                    (SELECT address FROM loading WHERE source = 'ofac-sls')""")
            n = db.execute("SELECT count(DISTINCT chain || ' ' || address) FROM loading WHERE source = ?", (id,)).fetchone()[0]
            if not n and id != "ofac-sdn":
                raise ValueError("no addresses found: the list's format may have changed")
        except Exception as e:
            print("FAILED")
            raise RuntimeError("%s: %s" % (id, e)) from e
        db.execute("INSERT INTO sources VALUES (?,?,?,?,?,?)", (id, u, sha, at, n, st.skipped))
        print("%8d addresses, %d skipped" % (n, st.skipped), flush=True)
    # In the addresses' order, so that an address's rows lie together.
    db.execute("INSERT INTO addresses SELECT DISTINCT * FROM loading ORDER BY address, chain, source")
    db.execute("CREATE INDEX addresses_address ON addresses (address, chain)")
    db.execute("CREATE INDEX addresses_entry ON addresses (entry_id) WHERE entry_id IS NOT NULL")
    db.execute("CREATE INDEX ties_other ON ties (other_id)")
    db.commit()
    db.execute("ANALYZE")
    db.commit()


def write_jsonl(db, path):
    """One line per row of addresses, with its entry."""
    with open(path + ".part", "w", encoding="utf-8") as f:
        cur = db.execute("""SELECT a.*, e.type, e.listed, e.until, e.programs, e.details
            FROM addresses a LEFT JOIN entries e ON e.id = a.entry_id ORDER BY a.rowid""")
        names = [c[0] for c in cur.description]
        for row in cur:
            r = {k: v for k, v in zip(names, row) if v not in (None, "")}
            for k in ("programs", "details"):
                if k in r:
                    r[k] = json.loads(r[k])
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.replace(path + ".part", path)


# The lists for Gallium: file, title, colour, warn, which rows, licence, about.
# Left out: wallet-attribution's copies of the official lists, and
# "underground-mention" (an address merely seen in a leaked forum database).
ATTRIBUTION = "source = 'wallet-attribution' AND category IN (%s)"
MIXED = "Each source's own, see github.com/prettydeath/wallet-attribution"
LISTS = [
    ("restricted-us.db", "US sanctions (OFAC)", "red", True, "source IN ('ofac-sls', 'ofac-sdn')", "Public domain",
     "Addresses on the SDN list of the US Treasury's Office of Foreign Assets Control."),
    ("restricted-uk.db", "UK sanctions", "red", True, "source = 'uk-fcdo'", "Open Government Licence v3.0",
     "Addresses named in the UK Sanctions List."),
    ("restricted-il.db", "Israeli seizure orders (NBCTF)", "red", True, "source = 'il-nbctf'", "CC BY-NC 4.0: non-commercial use only",
     "Addresses in the seizure orders of Israel's NBCTF, through OpenSanctions."),
    ("exchanges.db", "Exchanges", "blue", False, ATTRIBUTION % "'exchange'", MIXED,
     "Addresses exchanges published or were found to use. Most of their customers' deposit addresses are not known."),
    ("ransomware.db", "Ransomware", "orange", True, ATTRIBUTION % "'ransomware'", MIXED, "Addresses ransoms were asked or paid to."),
    ("scams.db", "Scams", "orange", True, ATTRIBUTION % "'scam'", MIXED, "Addresses reported in scams, most of them from blackmail by e-mail."),
    ("crime.db", "Hacks, darknet markets, terrorism", "orange", True, ATTRIBUTION % "'hack','darknet','terrorism','extremism'", MIXED,
     "Addresses tied to hacks, darknet markets, and the financing of terrorism or extremism."),
    ("mixers.db", "Mixers and CoinJoin", "purple", False, ATTRIBUTION % "'mixer'", MIXED, "Addresses of mixing services and of CoinJoin transactions."),
    ("mining.db", "Mining pools", "grey", False, ATTRIBUTION % "'mining'", MIXED, "Addresses of mining pools."),
    ("services.db", "Services", "grey", False, ATTRIBUTION % "'service','gambling','entity'", MIXED, "Addresses of other known services, companies and projects."),
]


def write_lists(db, folder):
    made = time.strftime("%Y-%m-%d", time.gmtime(db.execute("SELECT max(retrieved_at) FROM sources").fetchone()[0]))
    for file, title, color, warn, which, license, about in LISTS:
        rows = db.execute("SELECT address, CASE entity WHEN '' THEN label ELSE entity END, CASE label WHEN entity THEN '' ELSE label END "
                          "FROM addresses WHERE chain = 'btc' AND %s ORDER BY rowid" % which).fetchall()
        if not rows:
            continue
        sources = db.execute("SELECT DISTINCT s.url FROM sources s JOIN addresses a ON a.source = s.id WHERE a.chain = 'btc' AND %s"
                             % which.replace("source ", "a.source ")).fetchall()
        path = os.path.join(folder, file)
        n = write_list(path, rows, title, color, warn, about, " ".join(u for u, in sources), license, made)
        print("%-20s%8d addresses, %5.1f MB" % (file, n, os.path.getsize(path) / 1e6))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("db", nargs="?", default="lists.db", help="the SQLite file to write (default: ./lists.db)")
    p.add_argument("--jsonl", metavar="FILE", help="write the addresses as JSON lines too")
    p.add_argument("--raw", metavar="FOLDER", help="keep the downloaded files there")
    p.add_argument("--skip", metavar="ID", action="append", default=[], choices=[s[0] for s in SOURCES], help="leave a source out (repeatable)")
    p.add_argument("--lists", metavar="FOLDER", help="write the lists for Gallium there, and no lists.db")
    p.add_argument("--from", metavar="FILE", dest="source", help="with --lists: take them from this lists.db, download nothing")
    args = p.parse_args()
    if args.source:
        if not args.lists:
            p.error("--from goes with --lists")
        try:
            os.makedirs(args.lists, exist_ok=True)
            db = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(os.path.abspath(args.source)), uri=True)
            try:
                write_lists(db, args.lists)
            finally:
                db.close()
        except (OSError, sqlite3.Error) as e:
            print("error: %s" % e, file=sys.stderr)
            return 1
        return 0
    if args.lists:
        os.makedirs(args.lists, exist_ok=True)
    work = tempfile.TemporaryDirectory()
    out = os.path.join(work.name, "lists.db") if args.lists else os.path.abspath(args.db)
    part = out + ".part"
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if args.raw:
        os.makedirs(args.raw, exist_ok=True)
    if os.path.exists(part):
        os.remove(part)  # of a run that was interrupted
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db = sqlite3.connect(part)
            try:
                build(db, args.raw or tmp, args.skip)
                if args.jsonl:
                    write_jsonl(db, args.jsonl)
                if args.lists:
                    write_lists(db, args.lists)
            finally:
                db.close()
        os.replace(part, out)
    except (RuntimeError, OSError, sqlite3.Error) as e:
        print("error: %s\n%s was not changed" % (e, args.lists or out), file=sys.stderr)
        return 1
    finally:
        if os.path.exists(part):
            os.remove(part)
        work.cleanup()
    if args.lists:
        return 0
    print("%s: %.1f MB" % (out, os.path.getsize(out) / 1e6))
    return 0


if __name__ == "__main__":
    sys.exit(main())
