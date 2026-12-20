import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import engine, site, slack, sources  # noqa: E402

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)

GHSA = [{"ghsa_id": "GHSA-f1", "cve_id": "CVE-2026-4444", "summary": "RCE in express-thing", "severity": "critical",
         "html_url": "https://github.com/advisories/GHSA-f1",
         "vulnerabilities": [
             {"package": {"ecosystem": "npm", "name": "express-thing"}, "first_patched_version": "4.19.2"},
             {"package": {"ecosystem": "npm", "name": "old-shape"}, "first_patched_version": {"identifier": "1.0.1"}},
             {"package": {"ecosystem": "npm", "name": "unfixed"}, "first_patched_version": None},
             {"package": {"ecosystem": "npm", "name": "evil"}, "first_patched_version": "<img src=x>"},
         ]}]

KEV = {"vulnerabilities": [{
    "cveID": "CVE-2026-4444", "vendorProject": "Fortinet", "product": "FortiOS", "dateAdded": "2026-12-19",
    "notes": "https://nvd.nist.gov/vuln/detail/CVE-2026-4444 ; https://fortiguard.fortinet.com/psirt/FG-IR-26-001 ; "
             "https://www.cisa.gov/x"}]}


class FixTests(unittest.TestCase):
    def test_ghsa_patched_versions(self):
        f = sources.parse_ghsa(GHSA)[0]
        self.assertEqual(f.fixed_in, {"express-thing": "4.19.2", "old-shape": "1.0.1", "unfixed": ""})

    def test_kev_vendor_advisory(self):
        f = sources.parse_kev(KEV, 7, NOW)[0]
        self.assertEqual(f.advisory, "https://fortiguard.fortinet.com/psirt/FG-IR-26-001")
        self.assertEqual(sources.vendor_advisory("see https://nvd.nist.gov/x only"), "")
        self.assertEqual(sources.vendor_advisory(None), "")
        self.assertEqual(sources.vendor_advisory("http://insecure.example/x"), "")

    def test_merge_keeps_both(self):
        f = engine.merge(sources.parse_ghsa(GHSA) + sources.parse_kev(KEV, 7, NOW))[0]
        self.assertEqual(f.fixed_in["express-thing"], "4.19.2")
        self.assertTrue(f.advisory.startswith("https://fortiguard"))

    def test_slack_lines(self):
        f = sources.parse_ghsa(GHSA)[0]
        text = slack.fix_text(f)
        self.assertIn("*Fixed in:* express-thing 4.19.2, old-shape 1.0.1", text)
        self.assertIn("*No fix yet:* unfixed", text)
        self.assertNotIn("<img", text)
        k = sources.parse_kev(KEV, 7, NOW)[0]
        self.assertIn("<https://fortiguard.fortinet.com/psirt/FG-IR-26-001|Vendor advisory>", slack.fix_text(k))
        self.assertIn("Fixed in", json.dumps(slack.format_blocks([f])))

    def test_page_and_archive(self):
        f = sources.parse_ghsa(GHSA)[0]
        k = sources.parse_kev(KEV, 7, NOW)[0]
        k.key = k.cve = "CVE-2026-5555"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "h.json"
            site.update_history(path, [f, k], NOW)
            f2 = sources.parse_ghsa(GHSA)[0]
            f2.fixed_in = {"unfixed": ""}  # a later listing with less detail
            recs = site.update_history(path, [f2], NOW)
        r = next(x for x in recs if x["key"] == "CVE-2026-4444")
        self.assertEqual(r["fixed_in"]["express-thing"], "4.19.2")
        page = site.render_html(recs, "2026-12-20T00:00:00Z")
        self.assertIn('<div class="fix ok">Fixed in express-thing 4.19.2, old-shape 1.0.1</div>', page)
        self.assertIn("No fix yet: unfixed", page)
        self.assertIn('href="https://fortiguard.fortinet.com/psirt/FG-IR-26-001"', page)
        self.assertIn('data-flags="critical active fixed"', page)
        # hostile stored values are cleaned
        bad = site.clean_record({"key": "x", "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-01T00:00:00Z",
                                 "fixed_in": {"a": 1, 2: "x", "ok": "1.2"}, "advisory": "javascript:alert(1)"})
        self.assertEqual((bad["fixed_in"], bad["advisory"]), ({"ok": "1.2"}, ""))
        self.assertNotIn("<script", site.render_html([bad], "2026-12-01T00:00:00Z").replace('<script src="app.js"', ""))


if __name__ == "__main__":
    unittest.main()
