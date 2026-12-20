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
            site.update_history(path, [old, evil()], NOW - timedelta(days=40))
            site.update_history(path, [evil()], NOW - timedelta(days=1))
            recs = site.update_history(path, [], NOW)
            self.assertEqual([r["key"] for r in recs], ["CVE-2026-1234"])
            self.assertEqual(recs[0]["first_seen"], "2026-11-10T12:00:00Z")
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
        self.assertIn('data-flags="exploited trending critical"', page)
        self.assertIn('data-sev=""', page)  # unknown severity value dropped
        attr = page.split('data-search="', 1)[1].split('"', 1)[0]
        self.assertNotIn("<", attr)
        self.assertIn("&lt;script&gt;", attr)

    def test_app_js_never_builds_html(self):
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
                    "fetch(", "XMLHttpRequest", "setAttribute(\"on"):
            self.assertNotIn(bad, site.APP_JS, bad)

    def test_empty_page(self):
        self.assertIn("No findings yet", site.render_html([], "2026-12-20T12:00:00Z"))


if __name__ == "__main__":
    unittest.main()
