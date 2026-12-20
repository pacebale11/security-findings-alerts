import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import site  # noqa: E402
from secalerts.models import Finding  # noqa: E402

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def evil() -> Finding:
    return Finding(
        key="CVE-2026-1234", cve="CVE-2026-1234",
        title='<script>alert(1)</script>"><img src=x onerror=alert(2)>',
        url="javascript:alert(3)",
        summary="<iframe src=//evil></iframe>",
        sources={"cvemon", "rss"}, hype=80, in_kev=True,
        severity='critical" onmouseover="x', cvss=9.8,
        products={"<b>pkg</b>"},
        links={"rss": "data:text/html,<script>alert(4)</script>", "cvemon": "https://cvemon.intruder.io/x"},
        score=95,
    )


class SiteTests(unittest.TestCase):
    def test_safe_url(self):
        self.assertEqual(site.safe_url("https://a.com/x?y=1"), "https://a.com/x?y=1")
        for bad in ["javascript:alert(1)", "JaVaScRiPt:x", "data:text/html,x", "//evil.com", "https://",
                    "https://a.com/\nx", "vbscript:x", "", None]:
            self.assertEqual(site.safe_url(bad), "", bad)

    def test_html_is_escaped_with_no_inline_script(self):
        rec = site.to_record(evil(), "2026-12-20T12:00:00Z")
        page = site.render_html([rec], "2026-12-20T12:00:00Z", "https://github.com/o/r")
        self.assertEqual(page.replace('<script src="app.js" defer></script>', "").count("<script"), 0)
        self.assertNotIn("<iframe", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<b>pkg", page)
        self.assertNotIn("javascript:", page)
        self.assertNotIn("data:text/html", page)
        self.assertNotIn("onmouseover", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn('href="https://cvemon.intruder.io/x"', page)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2026-1234", page)
        self.assertIn("Exploited", page)

    def test_record_drops_bad_links(self):
        rec = site.to_record(evil(), "t")
        self.assertEqual(rec["url"], "")
        self.assertEqual(rec["links"], {"cvemon": "https://cvemon.intruder.io/x"})
        self.assertTrue(rec["trending"] and rec["exploited"])

    def test_history_keeps_first_seen_and_prunes(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "history.json"
            old = Finding(key="OLD", title="old", url="https://e.com", score=40)
            site.update_history(path, [old, evil()], NOW - timedelta(days=100))
            site.update_history(path, [evil()], NOW - timedelta(days=1))
            recs = site.update_history(path, [], NOW)
            self.assertEqual([r["key"] for r in recs], ["CVE-2026-1234"])
            self.assertEqual(recs[0]["first_seen"], "2026-09-11T12:00:00Z")
            self.assertEqual(recs[0]["last_seen"], "2026-12-19T12:00:00Z")

    def test_write_site_outputs_only_public_files(self):
        with tempfile.TemporaryDirectory() as d:
            site.write_site(d, [site.to_record(evil(), "t")], NOW)
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()),
                             [".nojekyll", "app.js", "findings.json", "index.html", "style.css"])
            data = json.loads((Path(d) / "findings.json").read_text())
            self.assertEqual(data["generated"], "2026-12-20T12:00:00Z")
            self.assertEqual(len(data["findings"]), 1)

    def test_search_data_is_escaped_and_script_is_same_origin(self):
        rec = site.to_record(evil(), "2026-12-20T12:00:00Z")
        page = site.render_html([rec], "2026-12-20T12:00:00Z")
        self.assertEqual(page.count("<script"), 1)
        self.assertIn('<script src="app.js" defer></script>', page)
        self.assertIn("script-src 'self'", page)
        self.assertIn('data-flags="exploited trending critical active"', page)
        self.assertIn('data-sev=""', page)  # unknown severity value dropped
        attr = page.split('data-search="', 1)[1].split('"', 1)[0]
        self.assertNotIn("<", attr)
        self.assertIn("&lt;script&gt;", attr)

    def test_app_js_never_builds_html(self):
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
                    "fetch(", "XMLHttpRequest", "setAttribute(\"on"):
            self.assertNotIn(bad, site.APP_JS, bad)

    def test_exploited_is_sticky_and_dated(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "h.json"
            f = Finding(key="CVE-2026-5555", cve="CVE-2026-5555", title="Fortinet thing", url="https://e.com",
                        sources={"cvemon"}, cvss=9.6, score=40)
            site.update_history(path, [f], NOW - timedelta(days=3))
            kev = Finding(key="CVE-2026-5555", cve="CVE-2026-5555", title="Fortinet thing", url="https://e.com",
                          sources={"cisa_kev"}, in_kev=True, score=50)
            site.update_history(path, [kev], NOW - timedelta(days=1))
            recs = site.update_history(path, [], NOW)  # gone from all feeds: still archived
            r = recs[0]
            self.assertTrue(r["exploited"])
            self.assertEqual(r["sources"], ["cisa_kev", "cvemon"])  # details from both sources kept
            self.assertEqual(r["first_seen"], "2026-12-17T12:00:00Z")
            self.assertEqual(r["exploited_at"], "2026-12-19T12:00:00Z")
            self.assertEqual(r["cvss"], 9.6)
            page = site.render_html(recs, "2026-12-21T12:00:00Z")  # 2 days after last listed
            self.assertIn("Exploited since Dec 19", page)
            self.assertIn('<tr class=past', page)
            self.assertIn("last listed Dec 19", page)
            self.assertNotIn(" active\"", page)
            # Already exploited when first seen: no "since" date.
            site.update_history(Path(d) / "h2.json", [kev], NOW)
            self.assertIsNone(json.loads((Path(d) / "h2.json").read_text())[0]["exploited_at"])

    def test_seed_from_published_json_is_revalidated(self):
        published = {"generated": "x", "findings": [
            {"key": "CVE-2026-7777", "cve": "CVE-2026-7777", "title": "<b>t</b>", "url": "javascript:x",
             "summary": 5, "score": "99", "exploited": "yes", "severity": "<evil>", "cvss": 9.1,
             "products": ["a", 3], "sources": ["cvemon"], "links": {"cvemon": "data:x", "ok": "https://e.com"},
             "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-19T00:00:00Z"},
            {"key": "bad", "first_seen": "yesterday", "last_seen": "2026-12-19T00:00:00Z"},
            "junk", None]}
        seed = site.load_records(published)
        self.assertEqual(len(seed), 1)
        r = seed[0]
        self.assertEqual((r["url"], r["summary"], r["score"], r["exploited"], r["severity"]), ("", "", 0.0, False, None))
        self.assertEqual(r["products"], ["a"])
        self.assertEqual(r["links"], {"ok": "https://e.com"})
        with tempfile.TemporaryDirectory() as d:
            recs = site.update_history(Path(d) / "h.json", [], NOW, seed=seed)
            self.assertEqual([x["key"] for x in recs], ["CVE-2026-7777"])
            # an existing local archive wins over the seed
            recs = site.update_history(Path(d) / "h.json", [], NOW, seed=[])
            self.assertEqual(len(recs), 1)

    def test_empty_page(self):
        self.assertIn("No findings yet", site.render_html([], "2026-12-20T12:00:00Z"))


if __name__ == "__main__":
    unittest.main()
