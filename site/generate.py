#!/usr/bin/env python3
"""The Gallium website: python3 site/generate.py OUT (make site OUT=dir).

Writes a static site to OUT from docs/site.json, the docs it cites, the
screenshots in dist/ (make shots) and the release tags, and the
repository's README.md from the same data. Page layout and
pieces are in site/templates/, styles and script in site/assets/.
Nothing is written if a cited heading, screenshot or version is wrong.
Standard library only.
"""

import datetime
import hashlib
import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"
TEMPLATES = SITE / "templates"

# Docs a "source" may cite.
DOCS = ["FEATURES.md", "ARCHITECTURE.md", "SECURITY.md", "HARDWARE.md", "TESTS.md", "THREATS.md", "BITCOIN.md"]

# Cited only by what is "planned" in the hardening table.
PLAN = "PLAN.md"
SYSTEMS = ["macOS", "Linux", "Windows"]
STATES = {"yes": "Yes", "no": "Not yet", "planned": "Planned"}

# Kept in OUT when it is replaced (the site repository's own files).
KEEP = {".git", ".github", "CNAME", "README.md", "LICENSE"}
MARK = ".gallium-site"


class Problems(Exception):
    pass


# ---------------------------------------------------------------- docs


def headings(md):
    """The headings of a Markdown text, without their #s, outside fences."""
    out, fence = [], False
    for line in md.splitlines():
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        m = None if fence else re.match(r"(#{1,6}) (.*)", line)
        if m:
            out.append(m.group(2).strip())
    return out


def says(code, text):
    """Whether Rust or Slint source has this text in a string."""
    return text.replace("\n", "\\n").replace('"', '\\"') in code


def slug(heading):
    """GitHub's anchor for a heading."""
    out = []
    for c in heading.lower():
        if c == " ":
            out.append("-")
        elif c.isalnum() or c in "-_":
            out.append(c)
    return "".join(out)


def section(md, heading):
    """The lines under a heading, up to the next one of its level or higher."""
    out, level = [], 0
    for line in md.splitlines():
        m = re.match(r"(#{1,6}) (.*)", line)
        if level:
            if m and len(m.group(1)) <= level:
                break
            out.append(line)
        elif m and m.group(2).strip() == heading:
            level = len(m.group(1))
    return out


def cells(line):
    """A Markdown table row's cells; None for other lines and separators."""
    line = line.strip()
    if len(line) < 2 or not (line.startswith("|") and line.endswith("|")):
        return None
    row = [c.strip() for c in line[1:-1].split("|")]
    if all(re.fullmatch(r":?-*:?", c) for c in row):
        return None
    return row


def hardware_runs(md):
    """HARDWARE.md's table: dicts of date, device, what, result."""
    runs = []
    for line in md.splitlines():
        row = cells(line)
        if row and len(row) == 4 and row[0] != "Date":
            runs.append(dict(zip(("date", "device", "what", "result"), row)))
    return runs


def emulator_suites(md):
    """The bold names in the first column of TESTS.md §2."""
    out = []
    for line in section(md, "2. Hardware simulators and emulators"):
        row = cells(line)
        m = row and re.fullmatch(r"\*\*(.+)\*\*", row[0])
        if m:
            out.append(m.group(1))
    return out


def security_issues(md):
    """SECURITY.md's '### S<n> — title (severity)' headings with their area."""
    out, area = [], ""
    for line in md.splitlines():
        if line.startswith("## "):
            area = line[3:].strip()
            continue
        m = re.fullmatch(r"### (S\d+) — (.*) \((\w+)\)", line.strip())
        if m:
            out.append(dict(id=m.group(1), title=m.group(2), severity=m.group(3),
                            area=area, heading=line[4:].strip()))
    return out


WHERE = {"protected": "yes", "partly": "partly", "not protected": "no"}


def issue_where(md, heading):
    """An issue's 'Where' bullets as (system, state, note)."""
    out, on = [], False
    for line in section(md, heading):
        if line.startswith("- "):
            on = line.startswith("- **Where**:")
        elif on and line.startswith("  - "):
            out.append(line[4:].strip())
        elif on and out and line.strip():
            out[-1] += " " + line.strip()
    rows = [re.fullmatch(r"(.+): \*\*(.+?)\*\*(?: \((.*)\))?", l) for l in out]
    return [(m.group(1), m.group(2), m.group(3) or "") if m else (l, "", "")
            for l, m in zip(out, rows)]


def bold_bullets(md, heading):
    """'- **Lead**: text' bullets of a section as (lead, the rest as written:
    ': text' or ' (`x`): text'), continuation lines joined."""
    out = []
    for line in section(md, heading):
        m = re.match(r"- \*\*(.+?)\*\*(.*)", line)
        if m:
            out.append([m.group(1), m.group(2).rstrip()])
        elif out and line.startswith("  ") and line.strip():
            out[-1][1] += " " + line.strip()
    return [tuple(b) for b in out]


def bullets(md, heading):
    return [l[2:].strip() for l in section(md, heading) if l.startswith("- ")]


# ---------------------------------------------------------------- html


def esc(s):
    return html.escape(str(s), quote=True)


TOKEN = re.compile(r"`([^`]+)`|\*\*([^\s*](?:.*?[^\s])?)\*\*|\*([^*\s](?:[^*]*[^*\s])?)\*")


def inline(s):
    """Escapes s, then renders `code`, **bold** and *italic*."""
    s, out, pos = str(s), [], 0
    for m in TOKEN.finditer(s):
        out.append(esc(s[pos:m.start()]))
        code, bold, em = m.groups()
        if code is not None:
            out.append(f"<code>{esc(code)}</code>")
        elif bold is not None:
            out.append(f"<strong>{inline(bold)}</strong>")
        else:
            out.append(f"<em>{inline(em)}</em>")
        pos = m.end()
    out.append(esc(s[pos:]))
    return "".join(out)


_cache = {}


def render(template, **values):
    """Fills site/templates/<name>: {{{key}}} as raw HTML, {{key}} escaped."""
    if template not in _cache:
        _cache[template] = (TEMPLATES / template).read_text()
    text = _cache[template]

    def fill(m):
        raw, key = m.group(1) is not None, m.group(1) or m.group(2)
        if key not in values:
            raise Problems([f"template {template}: no value for {key}"])
        return str(values[key]) if raw else esc(values[key])

    return re.sub(r"\{\{\{\s*(\w+)\s*\}\}\}|\{\{\s*(\w+)\s*\}\}", fill, text)


# ---------------------------------------------------------------- site


def version_key(v):
    return tuple(int(p) for p in v.split("."))


def release_tags(repo):
    """Released versions, newest first, with their dates (from git tags)."""
    try:
        text = subprocess.run(
            ["git", "-C", str(repo), "tag", "-l", "v*",
             "--format=%(refname:short) %(creatordate:short)"],
            check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return parse_tags(text)


def with_current(releases, version, today):
    """The version in Cargo.toml counts as released before it has its tag:
    README.md is made for it first, as the tag may add nothing but checksums."""
    known = [v for v, _ in releases]
    if version in known or (known and version_key(version) < version_key(known[0])):
        return releases
    print(f"site: {version} is not tagged yet: do not publish this website", file=sys.stderr)
    return [(version, today), *releases]


def with_earlier(releases, earlier):
    """The versions from before this repository (docs/site.json), without tags."""
    known = [v for v, _ in releases]
    return sorted([*releases, *((v, d) for v, d in earlier.items() if v not in known)],
                  key=lambda t: version_key(t[0]), reverse=True)


def parse_tags(text):
    tags = []
    for line in text.splitlines():
        parts = line.split()
        if parts and re.fullmatch(r"v\d+\.\d+\.\d+", parts[0]):
            tags.append((parts[0][1:], parts[1] if len(parts) > 1 else ""))
    return sorted(tags, key=lambda t: version_key(t[0]), reverse=True)


class Site:
    def __init__(self, repo, data, docs, releases):
        self.repo, self.data, self.docs, self.releases = repo, data, docs, releases
        self.problems = []
        self.copies = []  # (from, path in OUT)

    def site(self, key):
        return self.data.get("site", {}).get(key, "")

    def items(self, key):
        return self.data.get(key, [])

    def need(self, item, key, what):
        if not isinstance(item.get(key), str):
            self.problems.append(f'{what}: no "{key}"')
            return ""
        return item[key]

    def doc_link(self, file, heading=""):
        repo = self.site("repository")
        if not repo:
            return ""
        anchor = f"#{slug(heading)}" if heading else ""
        return f"{repo}/blob/{self.site('branch') or 'main'}/docs/{file}{anchor}"

    def source(self, item, what, docs=DOCS):
        """Checks an item's FILE.md#Heading source; its link on the repository."""
        src = self.need(item, "source", what)
        file, _, heading = src.partition("#")
        if file not in docs or not heading:
            self.problems.append(f"{what}: source {src!r} is not one of {docs} with #Heading")
        elif heading not in headings(self.docs[file]):
            self.problems.append(f"{what}: docs/{file} has no heading {heading!r}")
        else:
            return self.doc_link(file, heading)
        return ""

    def since(self, item, what):
        since = self.need(item, "since", what)
        if since and since != "next" and since not in [v for v, _ in self.releases]:
            known = ", ".join(v for v, _ in self.releases) or "none"
            self.problems.append(f'{what}: since {since!r} is neither "next" nor a release (tags: {known})')
        return since

    def latest(self):
        return self.releases[0][0] if self.releases else None

    def badge(self, since):
        if since == "next":
            return render("badge.html", kind="next", text="next release")
        if len(self.releases) > 1 and since == self.latest():
            return render("badge.html", kind="new", text=f"new in {since}")
        return ""

    def source_link(self, link):
        return render("source-link.html", href=link) if link else ""

    # -- sections

    def why(self):
        out = []
        for i, w in enumerate(self.items("why")):
            what = f"why[{i}]"
            # One with a section of its own on the page is a row by itself.
            section, more = w.get("section", ""), ""
            if section:
                if f'id="{section}"' not in "".join(t.read_text() for t in TEMPLATES.glob("*.html")):
                    self.problems.append(f"{what}: the page has no section {section!r}")
                more = render("explorer-guide.html", href=f"#{section}", text=self.need(w, "section_text", what))
            out.append(render("why.html", title=self.need(w, "title", what),
                              text=inline(self.need(w, "text", what)),
                              wide=" wide" if section else "", more=more,
                              badge=self.badge(self.since(w, what)) if "since" in w else "",
                              source=self.source_link(self.source(w, what))))
        return "".join(out)

    def separation(self):
        """How it works: screenshots with what goes from one to the next,
        then what each program has."""
        s = self.data.get("separation") or {}
        programs = []
        for i, p in enumerate(s.get("programs", [])):
            what = f"separation.programs[{i}]"
            lines = [render("program-line.html", kind=k, mark=m, text=inline(t))
                     for k, m in (("has", "✓"), ("not", "✕")) for t in p.get(k, [])]
            programs.append(render(
                "program.html", kind=self.need(p, "kind", what), name=self.need(p, "name", what),
                lines="".join(lines), attacked=inline(self.need(p, "attacked", what)),
                source=self.source_link(self.source(p, what))))
        flows = [self.flow(f, f"separation.flows[{i}]") for i, f in enumerate(s.get("flows", []))]
        return render("separation.html", title=self.need(s, "title", "separation"),
                      text=inline(self.need(s, "text", "separation")),
                      source=self.source_link(self.source(s, "separation")),
                      programs="".join(programs), flows="".join(flows))

    def explorer(self):
        """The block explorer: a picture beside each part's text."""
        e = self.data.get("explorer") or {}
        parts = []
        for i, p in enumerate(e.get("parts", [])):
            what = f"explorer.parts[{i}]"
            shot = self.need(p, "shot", what)
            src = self.repo / "dist" / shot
            if not src.is_file():
                self.problems.append(f"{what}: dist/{shot} is missing (make shots)")
            self.copies.append((src, f"img/{src.name}"))
            guide = ""
            if "guide" in p:
                if not (REPO / p["guide"]).is_file():
                    self.problems.append(f"{what}: {p['guide']} is missing")
                guide = render("explorer-guide.html", text=self.need(p, "guide_text", what),
                               href=f"{self.site('repository')}/blob/{self.site('branch') or 'main'}/{p['guide']}")
            parts.append(render(
                "explorer-part.html", guide=guide, title=self.need(p, "title", what), src=f"img/{src.name}",
                points="".join(f"<li>{inline(t)}</li>" for t in p.get("points", [])),
                text=inline(self.need(p, "text", what)),
                source=self.source_link(self.source(p, what))))
        return render("explorer.html", title=self.need(e, "title", "explorer"),
                      badge=self.badge(self.since(e, "explorer")),
                      text=inline(self.need(e, "text", "explorer")),
                      source=self.source_link(self.source(e, "explorer")), parts="".join(parts))

    def flow(self, f, what):
        """Panels in a row with an arrow between each two."""
        panels, arrows = f.get("panels", []), f.get("arrows", [])
        if len(arrows) != len(panels) - 1:
            self.problems.append(f"{what}: {len(panels)} panels need {len(panels) - 1} arrows, not {len(arrows)}")
        row = []
        for i, p in enumerate(panels):
            where = f"{what}.panels[{i}]"
            name, kind, shot = (self.need(p, k, where) for k in ("name", "kind", "shot"))
            if shot:
                src = self.repo / "dist" / shot
                if not src.is_file():
                    self.problems.append(f"{where}: dist/{shot} is missing (make shots)")
                self.copies.append((src, f"img/{src.name}"))
                picture = render("panel-shot.html", src=f"img/{src.name}", name=name)
            else:
                picture = render("panel-device.html", name=name)
            row.append(render("panel.html", kind=kind, name=name, tag=self.need(p, "tag", where),
                              text=inline(self.need(p, "text", where)), picture=picture))
            if i < len(arrows) and i < len(panels) - 1:
                a = arrows[i]
                row.append(render("arrow.html", kind="both" if a.get("both") else "one",
                                  text=inline(self.need(a, "text", f"{what}.arrows[{i}]"))))
        return render("flow.html", title=self.need(f, "title", what),
                      text=inline(self.need(f, "text", what)), row="".join(row),
                      source=self.source_link(self.source(f, what)))

    def shots(self):
        """The screenshots, in the groups they name, each as it first comes."""
        groups, names = {}, set()
        for i, s in enumerate(self.items("screenshots")):
            what = f"screenshots[{i}]"
            file = self.need(s, "file", what)
            src = self.repo / "dist" / file
            name = Path(file).name
            if not src.is_file():
                self.problems.append(f"{what}: dist/{file} is missing (make shots)")
            elif name in names:
                self.problems.append(f"{what}: {name} is used twice")
            names.add(name)
            self.copies.append((src, f"img/{name}"))
            badge = self.badge(self.since(s, what)) if "since" in s else ""
            if badge and s.get("look") == "new":  # there before, redesigned
                badge = render("badge.html", kind="new", text="New look")
            groups.setdefault(self.need(s, "group", what), []).append(
                render("shot.html", src=f"img/{name}", kind=s.get("kind", "app"),
                       title=self.need(s, "title", what), badge=badge,
                       caption=inline(self.need(s, "caption", what))))
        return "".join(render("shot-group.html", group=g, shots="".join(shots))
                       for g, shots in groups.items())

    def shots_note(self):
        note = self.data.get("screenshots_note") or {}
        self.source(note, "screenshots_note")
        return inline(self.need(note, "text", "screenshots_note"))

    def features(self):
        areas = {}
        for i, f in enumerate(self.items("features")):
            what = f"features[{i}]"
            since = self.since(f, what)
            card = render("feature.html", title=self.need(f, "title", what),
                          text=inline(self.need(f, "text", what)),
                          badge=self.badge(since),
                          source=self.source_link(self.source(f, what)),
                          next="next" if since == "next" else "")
            areas.setdefault(self.need(f, "area", what), []).append(card)
        return "".join(render("feature-area.html", area=a, id=slug(a), cards="".join(c))
                       for a, c in areas.items())

    def devices(self):
        """Each hardware item with its last real-device run (HARDWARE.md,
        results that start with "works") and its emulator suite (TESTS.md §2)."""
        runs = [r for r in hardware_runs(self.docs["HARDWARE.md"])
                if r["result"].lower().startswith("works")]
        suites = emulator_suites(self.docs["TESTS.md"])
        out = []
        for i, d in enumerate(self.items("hardware")):
            what = f"hardware[{i}]"
            matches = d.get("match") or []
            if not matches:
                self.problems.append(f'{what}: no "match"')
            mine = [r for r in runs if any(m in r["device"] for m in matches)]
            emu = d.get("emulator", "")
            if emu and emu not in suites:
                self.problems.append(f"{what}: TESTS.md §2 has no suite {emu!r} (has {suites})")
                emu = ""
            out.append(dict(
                name=self.need(d, "name", what),
                transport=self.need(d, "transport", what),
                text=d.get("text", ""),
                via=d.get("via", []),
                since=self.since(d, what),
                link=self.source(d, what),
                run=max(mine, key=lambda r: r["date"].replace("by ", "")) if mine else None,
                emulator=emu))
        return out

    def hardware(self):
        """The devices that ran on real hardware, and those that did not yet
        (HARDWARE.md decides which)."""
        tested, untested = [], []
        for d in self.devices():
            if d["run"]:
                status = [render("status.html", kind="real", text="✓ Tested on a real device",
                                 title=f"{d['run']['device']}: {d['run']['what']}",
                                 href=self.doc_link("HARDWARE.md"))]
            else:
                status = [render("status.html", kind="none", text="Untested · coming soon", title="",
                                 href=self.doc_link("HARDWARE.md", "Not yet run on a real device"))]
            if d["emulator"]:
                status.append(render("status.html", kind="emu", text="Emulator suite",
                                     title=f"TESTS.md §2: {d['emulator']}",
                                     href=self.doc_link("TESTS.md", "2. Hardware simulators and emulators")))
            (tested if d["run"] else untested).append(
                render("device.html", name=d["name"], text=inline(d["text"]),
                       via="".join(render("via.html", kind=slug(v), text=v) for v in d["via"]),
                       status="".join(status), badge=self.badge(d["since"]),
                       source=self.source_link(d["link"])))
        return "".join(tested), "".join(untested)

    def protections(self):
        out = []
        for i, p in enumerate(self.items("protections")):
            what = f"protections[{i}]"
            out.append(render("protection.html", title=self.need(p, "title", what),
                              text=inline(self.need(p, "text", what)),
                              source=self.source_link(self.source(p, what))))
        return "".join(out)

    def hardening(self):
        """What each system enforces on Gallium, one row per protection."""
        rows = []
        for i, p in enumerate(self.items("hardening")):
            cells = []
            for name in SYSTEMS:
                what = f"hardening[{i}].{name}"
                cell = p.get(name) or {}
                state = self.need(cell, "state", what)
                if state not in STATES:
                    self.problems.append(f"{what}: state {state!r} is not one of {list(STATES)}")
                    continue
                link = self.source(cell, what, [PLAN] if state == "planned" else DOCS)
                since = self.since(cell, what) if "since" in cell else ""
                cells.append(render("hardening-cell.html", system=name, state=state, text=STATES[state],
                                    href=link, badge=self.badge(since),
                                    note=render("hardening-note.html", text=inline(cell["note"]))
                                    if cell.get("note") else ""))
            what = f"hardening[{i}]"
            rows.append(render("hardening-row.html", title=self.need(p, "title", what),
                               text=inline(self.need(p, "text", what)), cells="".join(cells)))
        return render("hardening.html", rows="".join(rows),
                      systems="".join(f"<th>{s}</th>" for s in SYSTEMS))

    def issues(self):
        issues = security_issues(self.docs["SECURITY.md"])
        if not issues:
            return render("no-issues.html")
        md, rows = self.docs["SECURITY.md"], []
        for i in issues:
            short = dict(bold_bullets(md, i["heading"])).get("In short", "").lstrip(": ")
            where = []
            for system, state, note in issue_where(md, i["heading"]):
                if state not in WHERE:
                    self.problems.append(f"SECURITY.md {i['id']}: where {system!r}: "
                                         f"{state!r} is not one of {list(WHERE)}")
                    continue
                where.append(render("issue-where.html", system=inline(system), state=WHERE[state],
                                    text=state.capitalize(), note=inline(f" – {note}" if note else "")))
            rows.append(render("issue.html", id=i["id"], area=i["area"], title=inline(i["title"]),
                               severity=i["severity"], href=self.doc_link("SECURITY.md", i["heading"]),
                               short=render("issue-short.html", text=inline(short)) if short else "",
                               where=render("issue-wheres.html", rows="".join(where)) if where else ""))
        rows = "".join(rows)
        note = self.data.get("issues_note") or {}
        link = self.source(note, "issues_note")
        return render("issues.html", rows=rows, count=len(issues),
                      note=inline(self.need(note, "text", "issues_note")),
                      source=self.source_link(link))

    def accepted(self):
        items = bold_bullets(self.docs["ARCHITECTURE.md"], "What the trust model accepts")
        if not items:
            self.problems.append("ARCHITECTURE.md: no bullets under 'What the trust model accepts'")
        return "".join(render("accepted.html", lead=inline(l), text=inline(t)) for l, t in items)

    def platforms(self):
        out = []
        for i, p in enumerate(self.items("platforms")):
            what = f"platforms[{i}]"
            out.append(render("platform.html", name=self.need(p, "name", what),
                              text=inline(self.need(p, "text", what)),
                              source=self.source_link(self.source(p, what))))
        return "".join(out)

    def releases_html(self):
        """What is new per version: the next release first, then each tag."""
        groups = {}
        for f in self.items("features"):
            groups.setdefault(f.get("since"), []).append(("feature", f.get("title", "")))
        for d in self.items("hardware"):
            groups.setdefault(d.get("since"), []).append(("hardware", d.get("name", "")))
        for i, x in enumerate(self.items("fixes")):
            what = f"fixes[{i}]"
            self.source(x, what)
            groups.setdefault(self.since(x, what), []).append(("fix", x.get("text", "")))
        out = []
        versions = [("next", "")] + list(self.releases)
        first = self.releases[-1][0] if self.releases else None
        for version, date in versions:
            entries = groups.get(version, [])
            if not entries:
                continue
            lines = "".join(render("release-item.html", kind=k, text=inline(t),
                                   label={"feature": "New", "hardware": "Device", "fix": "Fixed"}[k])
                            for k, t in entries)
            if version == "next":
                title, note = "Next release", "Built and in the repository; not yet in a release build."
            elif version == first:
                title, note = f"Gallium {version}", f"The first release · {date}"
            else:
                title, note = f"Gallium {version}", date
            out.append(render("release.html", title=title, note=note, items=lines,
                              kind="next" if version == "next" else "done"))
        return "".join(out)

    def download(self):
        """The latest release's .dmg: a link, or a copy into OUT/download/;
        nothing unless site.publish_builds is true."""
        if self.data.get("site", {}).get("publish_builds") is not True:
            return render("no-download.html",
                          reason="Ready-made builds are not published yet."), ""
        latest = self.latest()
        if not latest:
            return render("no-download.html", reason="No release has been tagged yet."), ""
        url = self.site("download_url")
        dmg = self.repo / "dist" / f"Gallium-{latest}.dmg"
        sha = ""
        if url:
            href = url.replace("{version}", latest)
        elif dmg.is_file():
            href = f"download/{dmg.name}"
            self.copies.append((dmg, href))
        else:
            print(f"site: dist/{dmg.name} not found: no download button", file=sys.stderr)
            return render("no-download.html",
                          reason=f"The {latest} disk image is not available here yet."), ""
        if dmg.is_file():
            sha = hashlib.sha256(dmg.read_bytes()).hexdigest()
            size = f"{dmg.stat().st_size / 1e6:.0f} MB"
        else:
            size = ""
        return (render("download.html", href=href, version=latest, size=size,
                       sha=sha,
                       date=self.releases[0][1]), href)

    def known(self):
        """The releases with lists in checksums/ (release-sums.sh)."""
        folder, lines, newest = self.repo / "checksums", [], None
        for version, _ in self.releases:
            links = [f'<a href="{html.escape(self.site("repository"))}/blob/main/checksums/{name}">{kind}</a>'
                     for kind in ("x86", "arm")
                     for name in [f"{version}-{kind}.sha256"] if (folder / name).is_file()]
            if links:
                newest = newest or version
                lines.append(f"<li>Gallium {version}: {' · '.join(links)}</li>")
        return render("known.html", version=newest, lists="".join(lines)) if lines else ""

    def page(self):
        repo = self.site("repository")
        download, href = self.download()
        tested, untested = self.hardware()
        values = dict(
            title=self.site("title"),
            headline=self.site("headline"),
            tagline=self.site("tagline"),
            lead=inline(self.site("lead")),
            url=self.site("url"),
            repository=repo,
            license=self.site("license"),
            independent=self.site("independent"),
            version=self.latest() or "",
            known=self.known(),
            hero_actions=(render("hero-download.html", href=href, version=self.latest())
                          if href else render("hero-build.html")),
            why=self.why(),
            separation=self.separation(),
            explorer=self.explorer(),
            shots=self.shots(),
            shots_note=self.shots_note(),
            features=self.features(),
            hardware=tested,
            untested=render("untested.html", devices=untested) if untested else "",
            protections=self.protections(),
            hardening=self.hardening(),
            issues=self.issues(),
            accepted=self.accepted(),
            releases=self.releases_html(),
            platforms=self.platforms(),
            download=download,
            clone=f"git clone {repo}.git" if repo else "git clone <repository>",
            security_link=self.doc_link("SECURITY.md"),
            architecture_link=self.doc_link("ARCHITECTURE.md"),
            features_link=self.doc_link("FEATURES.md"),
            hardware_link=self.doc_link("HARDWARE.md"),
            hero_app=self.hero("shots/history.png"),
            hero_signer=self.hero("signer-shots/signer-hold.png"),
        )
        return render("index.html", **values)

    def demo(self):
        """The demo page, with the programs' own words (site/demo/texts.json),
        each checked to stand in the source file it is taken from."""
        texts = {}
        for file, entries in json.loads((SITE / "demo/texts.json").read_text()).items():
            if file == "rule":
                continue
            code = (REPO / file).read_text()
            for key, text in entries.items():
                if key in texts:
                    self.problems.append(f"demo/texts.json: {key} is there twice")
                if not says(code, text):
                    self.problems.append(f"demo/texts.json: {file} no longer says {text!r} ({key})")
                texts[key] = text
        # "<" escaped: no text can end the script element it is in.
        return render("demo.html", title=self.site("title"),
                      texts=json.dumps(texts, ensure_ascii=False).replace("<", "\\u003c"))

    def readme(self):
        """The repository's README.md: the same facts as the page, in Markdown."""
        def md(s):  # one line of Markdown, as site.json writes it
            return " ".join(str(s).split())

        areas = {}
        for f in self.items("features"):
            areas.setdefault(f.get("area", ""), []).append(f.get("title", ""))
        features = "\n".join(f"- **{md(a)}**: {md(' · '.join(t))}" for a, t in areas.items())
        protections = "\n".join(f"- **{md(p.get('title', ''))}**: {md(p.get('text', ''))}"
                                 for p in self.items("protections"))
        rows = []
        for d in self.devices():
            real = f"yes ({d['run']['date']})" if d["run"] else "not yet"
            rows.append(f"| {md(d['name'])} | {md(d['transport'])} | {real} | "
                        f"{'yes' if d['emulator'] else '—'} |")
        platforms = "\n".join(f"- **{md(p.get('name', ''))}**: {md(p.get('text', ''))}"
                               for p in self.items("platforms"))
        issues = security_issues(self.docs["SECURITY.md"])
        counts = {}
        for i in issues:
            counts[i["severity"]] = counts.get(i["severity"], 0) + 1
        open_issues = (f"{len(issues)} open ({', '.join(f'{n} {k}' for k, n in counts.items())})"
                       if issues else "none open")
        repo = self.site("repository")
        return render(
            "README.md",
            version=self.latest() or "",
            title=self.site("title"),
            tagline=md(self.site("tagline")),
            lead=md(self.site("lead")),
            url=self.site("url"),
            screenshot=f"{self.site('url')}/img/history.png",  # the page's hero
            features=features,
            protections=protections,
            hardware="\n".join(rows),
            platforms=platforms,
            issues=open_issues,
            clone=f"git clone {repo}.git" if repo else "git clone <repository>",
            license=self.site("license"),
            independent=md(self.site("independent")),
            features_link=self.doc_link("FEATURES.md"),
            architecture_link=self.doc_link("ARCHITECTURE.md"),
            security_link=self.doc_link("SECURITY.md"),
            threats_link=self.doc_link("THREATS.md"),
            hardware_link=self.doc_link("HARDWARE.md"),
            tests_link=self.doc_link("TESTS.md"),
        )

    def hero(self, file):
        if not (self.repo / "dist" / file).is_file():
            self.problems.append(f"hero: dist/{file} is missing (make shots)")
        name = Path(file).name
        self.copies.append((self.repo / "dist" / file, f"img/{name}"))
        return f"img/{name}"


def build(repo, out):
    data = json.loads((repo / "docs/site.json").read_text())
    docs = {d: (repo / "docs" / d).read_text() for d in [*DOCS, PLAN]}
    version = re.search(r'^version = "(\d+\.\d+\.\d+)"', (repo / "Cargo.toml").read_text(), re.M).group(1)
    releases = with_current(with_earlier(release_tags(repo), data.get("earlier_releases", {})),
                            version, datetime.date.today().isoformat())
    site = Site(repo, data, docs, releases)
    try:
        index = site.page()
        demo = site.demo()
        readme = site.readme()
    except Problems as p:
        site.problems += p.args[0]
    if site.problems:
        raise Problems(site.problems)

    prepare(out)
    for src, dest in site.copies + [
        (SITE / "assets/style.css", "style.css"),
        (SITE / "assets/site.js", "site.js"),
        (SITE / "demo/model.js", "demo-model.js"),
        (SITE / "demo/demo.js", "demo.js"),
        (SITE / "demo/demo.css", "demo.css"),
        (SITE / "assets/MadeWithSlint-logo-dark.svg", "img/made-with-slint.svg"),
        (repo / "assets/icon.svg", "icon.svg"),
    ]:
        (out / dest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out / dest)
    (out / "index.html").write_text(index)
    (out / "demo.html").write_text(demo)
    (repo / "README.md").write_text(readme)
    (out / ".nojekyll").write_text("")  # GitHub Pages: no Jekyll
    (out / MARK).write_text("Made by `make site` in the Gallium repository; "
                            "everything here but .git, CNAME and README.md is replaced on each run.\n")


def prepare(out):
    """Empties OUT for a new site, keeping KEEP; refuses a folder it did not make."""
    if out.resolve() == REPO or REPO in out.resolve().parents:
        raise Problems([f"{out}: inside the repository; give a folder outside it"])
    out.mkdir(parents=True, exist_ok=True)
    others = [p.name for p in out.iterdir() if p.name not in KEEP]
    if others and not (out / MARK).exists():
        raise Problems([f"{out} holds files not made by make site ({', '.join(sorted(others)[:5])}…); "
                        "empty it or pick another folder"])
    for p in out.iterdir():
        if p.name in KEEP:
            continue
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()


def main(argv):
    if len(argv) != 2:
        print("usage: generate.py OUT", file=sys.stderr)
        return 2
    out = Path(argv[1]).expanduser()
    try:
        build(REPO, out)
    except Problems as p:
        for line in p.args[0]:
            print(f"site: {line}", file=sys.stderr)
        print("site: nothing written", file=sys.stderr)
        return 1
    print(f"site: written to {out}; README.md written")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
