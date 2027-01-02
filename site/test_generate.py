#!/usr/bin/env python3
"""Tests of site/generate.py (make site runs them first)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate as g  # noqa: E402


class Docs(unittest.TestCase):
    def test_slugs_as_github_makes_them(self):
        self.assertEqual(g.slug("Hardware wallets"), "hardware-wallets")
        self.assertEqual(g.slug("8. Trust boundaries"), "8-trust-boundaries")
        self.assertEqual(g.slug("Foundation Passport (pipe 7)"), "foundation-passport-pipe-7")
        self.assertEqual(g.slug("3. Hardening (`crates/harden`)"), "3-hardening-cratesharden")
        self.assertEqual(g.slug("S1 — The app (high)"), "s1--the-app-high")
        self.assertEqual(g.slug("App–signer protocol"), "appsigner-protocol")

    def test_headings_skip_code_fences(self):
        self.assertEqual(g.headings("# A\n```\n# not\n```\n## B c\n#nope\n"), ["A", "B c"])

    def test_sections_end_at_their_level(self):
        md = "## X\na\n### Y\nb\n## Z\nc\n"
        self.assertEqual(g.section(md, "X"), ["a", "### Y", "b"])
        self.assertEqual(g.section(md, "Y"), ["b"])
        self.assertEqual(g.section(md, "Q"), [])

    def test_hardware_table(self):
        md = ("| Date | Device | What | Result |\n|---|---|---|---|\n"
              "| 2026-12-19 | Trezor Safe 3 | everything | works |\n")
        runs = g.hardware_runs(md)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["device"], "Trezor Safe 3")
        self.assertEqual(runs[0]["result"], "works")

    def test_emulators_from_section_two_only(self):
        md = ("## 1. Unit\n| **No** | x |\n## 2. Hardware simulators and emulators\n"
              "| Target | C |\n|---|---|\n| **Trezor** | make |\n## 3. F\n| **Fuzz** | y |\n")
        self.assertEqual(g.emulator_suites(md), ["Trezor"])

    def test_issues_with_areas(self):
        md = ("## Storage\n### S9 — Windows: files (low)\ntext\n### Not an issue\n"
              "## Other\n### S14 — The app (x) can (medium)\n")
        i = g.security_issues(md)
        self.assertEqual([x["id"] for x in i], ["S9", "S14"])
        self.assertEqual(i[0]["area"], "Storage")
        self.assertEqual(i[1]["title"], "The app (x) can")
        self.assertEqual(i[1]["severity"], "medium")
        self.assertEqual(i[1]["heading"], "S14 — The app (x) can (medium)")

    def test_where_an_issue_stands(self):
        md = ("### S1 — x (high)\n\n- **In short**: a\n  b\n- **Where**:\n  - Linux, new\n    kernel: **protected**\n"
              "  - macOS: **partly** (some `x`)\n  - Windows: maybe\n- **Source**: c\n  - no: **protected**\n")
        self.assertEqual(g.issue_where(md, "S1 — x (high)"),
                         [("Linux, new kernel", "protected", ""), ("macOS", "partly", "some `x`"),
                          ("Windows: maybe", "", "")])
        self.assertEqual(g.bold_bullets(md, "S1 — x (high)")[0], ("In short", ": a b"))

    def test_bold_bullets_keep_the_rest(self):
        md = "### Acc\n\nintro\n\n- **One**: a\n  b\n- **Two** (`x`): c\n### Next\n- **No**: d\n"
        self.assertEqual(g.bold_bullets(md, "Acc"), [("One", ": a b"), ("Two", " (`x`): c")])

    def test_tags_newest_first(self):
        tags = g.parse_tags("v1.0.0 2026-12-20\nv1.0.10 2027-01-02\nv1.0.2 2026-12-30\nnope\nv2 x\n")
        self.assertEqual([v for v, _ in tags], ["1.0.10", "1.0.2", "1.0.0"])
        self.assertEqual(tags[2][1], "2026-12-20")

    def test_a_version_counts_before_its_tag(self):
        tags = [("1.0.9", "a"), ("1.0.8", "b")]
        self.assertEqual(g.with_current(tags, "1.0.9", "now"), tags)
        self.assertEqual(g.with_current(tags, "1.0.8", "now"), tags)
        self.assertEqual(g.with_current(tags, "1.0.10", "now"), [("1.0.10", "now"), *tags])
        self.assertEqual(g.with_current([], "1.0.0", "now"), [("1.0.0", "now")])


class Html(unittest.TestCase):
    def test_inline(self):
        self.assertEqual(g.inline("a `b<c>` d"), "a <code>b&lt;c&gt;</code> d")
        self.assertEqual(g.inline("**a `b`**, *c*"), "<strong>a <code>b</code></strong>, <em>c</em>")
        self.assertEqual(g.inline("2 ** 3 `**`"), "2 ** 3 <code>**</code>")
        self.assertEqual(g.inline("<script>&"), "&lt;script&gt;&amp;")

    def test_a_news_line_is_one_cell_beside_its_label(self):
        # The line is a grid: code in its text must not become a cell.
        line = g.render("release-item.html", kind="fix", label="Fixed", text=g.inline("no `X` here"))
        self.assertIn('<span class="what">no <code>X</code> here</span></li>', line)

    def test_render_escapes_unless_triple(self):
        with tempfile.TemporaryDirectory() as d:
            old = g.TEMPLATES
            g.TEMPLATES, g._cache = Path(d), {}
            try:
                (Path(d) / "t.html").write_text("{{a}}|{{{b}}}")
                self.assertEqual(g.render("t.html", a="<i>", b="<i>"), "&lt;i&gt;|<i>")
                with self.assertRaises(g.Problems):
                    g.render("t.html", a="x")
            finally:
                g.TEMPLATES, g._cache = old, {}


class Site(unittest.TestCase):
    def site(self, **data):
        docs = {d: "" for d in g.DOCS}
        docs["FEATURES.md"] = "# Gallium\n## Wallets\n"
        return g.Site(Path("/nonexistent"), data, docs, [("1.0.0", "2026-12-20")])

    def test_sources_are_checked(self):
        s = self.site(site={"repository": "https://example.org/r"})
        self.assertEqual(s.source({"source": "FEATURES.md#Wallets"}, "x"),
                         "https://example.org/r/blob/main/docs/FEATURES.md#wallets")
        s.source({"source": "FEATURES.md#Gone"}, "y")
        s.source({"source": "IDEAS.md#Wallets"}, "z")
        s.source({}, "w")
        self.assertEqual(len(s.problems), 4)

    def flow(self, panels, arrows):
        return {"title": "F", "text": "", "source": "FEATURES.md#Wallets",
                "panels": [{"name": n, "kind": "app", "tag": "", "text": "", "shot": ""} for n in panels],
                "arrows": arrows}

    def test_flow_puts_an_arrow_between_panels(self):
        s = self.site()
        html = s.flow(self.flow("AB", [{"text": "x", "both": True}]), "f")
        self.assertEqual(s.problems, [])
        self.assertLess(html.index("<h4>A</h4>"), html.index('class="arrow both"'))
        self.assertLess(html.index('class="arrow both"'), html.index("<h4>B</h4>"))

    def test_flow_needs_its_arrows_and_screenshots(self):
        s = self.site()
        f = self.flow("ABC", [{"text": "x"}])
        f["panels"][0]["shot"] = "shots/gone.png"
        s.flow(f, "f")
        self.assertEqual(s.problems, ["f: 3 panels need 2 arrows, not 1",
                                      "f.panels[0]: dist/shots/gone.png is missing (make shots)"])

    def test_a_card_for_a_section(self):
        card = {"title": "C", "text": "t", "source": "FEATURES.md#Wallets", "since": "next", "section_text": "More"}
        s = self.site(why=[{**card, "section": "explorer"}])
        page = s.why()
        self.assertEqual(s.problems, [])
        for there in ('class="why wide"', 'href="#explorer"', "More", "next release"):
            self.assertIn(there, page)
        s = self.site(why=[{**card, "section": "gone"}])
        s.why()
        self.assertEqual(s.problems, ["why[0]: the page has no section 'gone'"])

    def test_the_explorers_parts(self):
        part = {"title": "P", "text": "**t**", "points": ["one", "two"],
                "source": "FEATURES.md#Wallets", "shot": "shots/gone.png",
                "guide": "INTELLIGENCE.md", "guide_text": "Guide"}
        s = self.site(explorer={"title": "E", "text": "", "source": "FEATURES.md#Wallets",
                                "since": "next", "parts": [part]})
        page = s.explorer()
        self.assertEqual(s.problems, ["explorer.parts[0]: dist/shots/gone.png is missing (make shots)"])
        for there in ('id="explorer"', "next release", "<strong>t</strong>", "<li>two</li>", "img/gone.png", "blob/main/INTELLIGENCE.md"):
            self.assertIn(there, page)

    def test_screenshots_in_their_groups(self):
        s = self.site(screenshots=[
            {"file": "a.png", "title": "A", "caption": "a", "group": "One", "since": "next"},
            {"file": "d.png", "title": "D", "caption": "d", "group": "Two", "since": "next", "look": "new"},
            {"file": "b.png", "title": "B", "caption": "b", "group": "Two"},
            {"file": "c.png", "title": "C", "caption": "c", "group": "One"}])
        page = s.shots()
        self.assertEqual(page.count('class="gallery"'), 2)
        order = [page.index(x) for x in ("One", "<strong>A", "<strong>C", "Two", "<strong>B")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(page.count("next release"), 1)
        self.assertEqual(page.count("New look"), 1)

    def test_since_is_next_or_a_release(self):
        s = self.site()
        s.since({"since": "next"}, "a")
        s.since({"since": "1.0.0"}, "b")
        self.assertEqual(s.problems, [])
        s.since({"since": "1.0.1"}, "c")
        self.assertEqual(len(s.problems), 1)

    def test_prepare_refuses_foreign_folders(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "CNAME").write_text("x")
            (out / ".git").mkdir()
            g.prepare(out)  # only kept files: fine
            (out / "mine.txt").write_text("x")
            with self.assertRaises(g.Problems):
                g.prepare(out)
            (out / g.MARK).write_text("")
            g.prepare(out)
            self.assertEqual(sorted(p.name for p in out.iterdir()), [".git", "CNAME"])
        with self.assertRaises(g.Problems):
            g.prepare(g.REPO / "dist" / "site")

    def test_no_builds_published_unless_asked(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "dist").mkdir()
            (repo / "dist/Gallium-1.0.0.dmg").write_bytes(b"x")
            for publish in (None, False, "yes"):
                site = {} if publish is None else {"publish_builds": publish}
                s = g.Site(repo, {"site": site}, {}, [("1.0.0", "2026-12-20")])
                html, href = s.download()
                self.assertEqual((href, s.copies), ("", []))
                self.assertNotIn(".dmg", html)
            s = g.Site(repo, {"site": {"publish_builds": True}}, {}, [("1.0.0", "2026-12-20")])
            self.assertEqual(s.download()[1], "download/Gallium-1.0.0.dmg")
            self.assertEqual(len(s.copies), 1)

    def test_earlier_releases_have_no_tag(self):
        earlier = {"1.0.2": "2026-01-01", "1.0.10": "2026-01-02", "1.1.0": "2026-01-03"}
        self.assertEqual(g.with_earlier([("1.1.0", "2026-02-02")], earlier),
                         [("1.1.0", "2026-02-02"), ("1.0.10", "2026-01-02"), ("1.0.2", "2026-01-01")])

    def test_known_checksums_only_of_releases_with_a_list(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            s = g.Site(repo, {"site": {"repository": "https://x/r"}}, {},
                       [("1.0.2", ""), ("1.0.1", ""), ("1.0.0", "")])
            self.assertEqual(s.known(), "")
            (repo / "checksums").mkdir()
            for name in ("1.0.1-x86", "1.0.1-arm", "1.0.0-x86", "9.9.9-arm"):
                (repo / f"checksums/{name}.sha256").write_text("")
            page = s.known()
            self.assertIn("V=1.0.1\n", page)
            self.assertIn("https://x/r/blob/main/checksums/1.0.1-arm.sha256", page)
            for absent in ("1.0.2", "1.0.0-arm", "9.9.9"):
                self.assertNotIn(absent, page)

    def test_readme_from_the_same_data(self):
        s = self.site(
            site={"title": "G", "url": "https://w.example", "repository": "https://example.org/r"},
            features=[{"area": "Wallets", "title": "A, b", "text": "", "source": "FEATURES.md#Wallets", "since": "1.0.0"},
                      {"area": "Wallets", "title": "C", "text": "", "source": "FEATURES.md#Wallets", "since": "next"}],
            hardware=[{"name": "Dev", "transport": "USB", "match": ["Dev"], "emulator": "",
                       "source": "FEATURES.md#Wallets", "since": "1.0.0"},
                      {"name": "Other", "transport": "NFC", "match": ["Other"], "emulator": "",
                       "source": "FEATURES.md#Wallets", "since": "1.0.0"}])
        s.docs["HARDWARE.md"] = ("| Date | Device | What | Result |\n|---|---|---|---|\n"
                                 "| 2026-12-19 | Dev 2 | all | works |\n| 2026-12-19 | Other | all | fails |\n")
        s.docs["SECURITY.md"] = "## A\n### S1 — x (high)\n### S2 — y (low)\n"
        md = s.readme()
        self.assertEqual(s.problems, [])
        self.assertIn("- **Wallets**: A, b · C\n", md)
        self.assertIn("| Dev | USB | yes (2026-12-19) | — |", md)
        self.assertIn("| Other | NFC | not yet | — |", md)
        self.assertIn("2 open (1 high, 1 low)", md)
        self.assertIn("https://w.example", md)
        self.assertIn("git clone https://example.org/r.git", md)

    def test_devices_not_run_yet_stand_apart(self):
        dev = {"text": "x", "transport": "USB", "via": ["USB"], "emulator": "",
               "source": "FEATURES.md#Wallets", "since": "1.0.0"}
        s = self.site(site={"title": "G", "url": "https://w.example", "repository": "https://example.org/r"},
                      hardware=[{**dev, "name": "Ran", "match": ["Ran"]},
                                {**dev, "name": "Failed", "match": ["Failed"]}])
        s.docs["HARDWARE.md"] = ("| Date | Device | What | Result |\n|---|---|---|---|\n"
                                 "| 2026-12-19 | Ran | all | works |\n| 2026-12-19 | Failed | all | fails |\n\n"
                                 "## Not yet run on a real device\n")
        tested, untested = s.hardware()
        self.assertEqual(s.problems, [])
        self.assertIn("Ran", tested)
        self.assertNotIn("Failed", tested)
        self.assertIn("Failed", untested)
        self.assertIn("Untested", untested)
        self.assertNotIn("Tested on a real device", untested)

    def test_the_demo_uses_the_programs_words(self):
        self.assertTrue(g.says('text("A", "One\\ntwo \\"x\\"")', 'One\ntwo "x"'))
        self.assertFalse(g.says('"One\\nthree"', "One\ntwo"))
        s = self.site(site={"title": "G"})
        page = s.demo()
        self.assertEqual(s.problems, [])
        texts = page.split('type="application/json">')[1].split("</script>")[0]
        self.assertEqual(json.loads(texts)["sign"], "SIGN?")

    def test_the_real_data_file_parses(self):
        data = json.loads((g.REPO / "docs/site.json").read_text())
        for key in ("site", "why", "separation", "explorer", "features", "hardware", "screenshots", "protections"):
            self.assertIn(key, data)


if __name__ == "__main__":
    unittest.main()
