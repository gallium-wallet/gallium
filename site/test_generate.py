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

    def test_bold_bullets_keep_the_rest(self):
        md = "### Acc\n\nintro\n\n- **One**: a\n  b\n- **Two** (`x`): c\n### Next\n- **No**: d\n"
        self.assertEqual(g.bold_bullets(md, "Acc"), [("One", ": a b"), ("Two", " (`x`): c")])

    def test_tags_newest_first(self):
        tags = g.parse_tags("v1.0.0 2026-12-20\nv1.0.10 2027-01-02\nv1.0.2 2026-12-30\nnope\nv2 x\n")
        self.assertEqual([v for v, _ in tags], ["1.0.10", "1.0.2", "1.0.0"])
        self.assertEqual(tags[2][1], "2026-12-20")


class Html(unittest.TestCase):
    def test_inline(self):
        self.assertEqual(g.inline("a `b<c>` d"), "a <code>b&lt;c&gt;</code> d")
        self.assertEqual(g.inline("**a `b`**, *c*"), "<strong>a <code>b</code></strong>, <em>c</em>")
        self.assertEqual(g.inline("2 ** 3 `**`"), "2 ** 3 <code>**</code>")
        self.assertEqual(g.inline("<script>&"), "&lt;script&gt;&amp;")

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

    def flow(self, *steps):
        return {"title": "F", "text": "", "source": "FEATURES.md#Wallets",
                "lanes": [{"name": n, "kind": "app"} for n in ("A", "B", "C")],
                "steps": [{"from": a, "to": b, "text": "x"} for a, b in steps]}

    def test_flow_steps_span_their_lanes(self):
        s = self.site()
        html = s.flow(self.flow(("A", "C"), ("C", "B"), ("B", "B")), "f")
        self.assertEqual(s.problems, [])
        across, back, stay = html.split("<li ")[1:]
        self.assertIn('class="right"', across)
        self.assertIn("grid-column: 1 / 4; --span: 3", across)
        self.assertIn("A → C", across)
        self.assertEqual(across.count('class="pass"'), 1)
        self.assertIn('class="left"', back)
        self.assertIn("grid-column: 2 / 4; --span: 2", back)
        self.assertNotIn('class="pass"', back)
        self.assertIn('class="stay"', stay)
        self.assertIn("grid-column: 2 / 3; --span: 1", stay)

    def test_flow_refuses_an_unknown_lane(self):
        s = self.site()
        s.flow(self.flow(("A", "D")), "f")
        self.assertEqual(s.problems, ["f.steps[0]: no lane 'D'"])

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

    def test_the_real_data_file_parses(self):
        data = json.loads((g.REPO / "docs/site.json").read_text())
        for key in ("site", "why", "separation", "features", "hardware", "screenshots", "protections"):
            self.assertIn(key, data)


if __name__ == "__main__":
    unittest.main()
