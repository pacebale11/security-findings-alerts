import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import engine, slack, sources  # noqa: E402
from secalerts.state import State  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)

KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-1111", "vendorProject": "Example", "product": "Gateway",
     "vulnerabilityName": "Example Gateway RCE", "dateAdded": "2026-12-12",
     "shortDescription": "RCE", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2020-0001", "vendorProject": "Old", "product": "Thing",
     "dateAdded": "2020-01-01", "knownRansomwareCampaignUse": "Unknown"},
]}

GHSA = [{"ghsa_id": "GHSA-aaaa", "cve_id": "CVE-2026-3333", "summary": "Prototype pollution in express-thing",
         "severity": "critical", "html_url": "https://github.com/advisories/GHSA-aaaa",
         "cvss": {"score": 9.8},
         "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "express-thing"}}]},
        {"ghsa_id": "GHSA-bbbb", "cve_id": None, "summary": "Low thing", "severity": "low",
         "html_url": "https://github.com/advisories/GHSA-bbbb", "vulnerabilities": []}]


class Tests(unittest.TestCase):
    def test_rss(self):
        fs = sources.parse_rss((FIX / "cvemon.xml").read_bytes(), "cvemon")
        self.assertEqual([f.cve for f in fs], ["CVE-2026-1111", "CVE-2026-2222"])
        self.assertEqual(fs[0].hype, 92)

    def test_kev_window(self):
        fs = sources.parse_kev(KEV, since_days=7, now=NOW)
        self.assertEqual(len(fs), 1)
        self.assertTrue(fs[0].ransomware)

    def test_merge_and_score(self):
        fs = (sources.parse_rss((FIX / "cvemon.xml").read_bytes(), "cvemon")
              + sources.parse_kev(KEV, 7, NOW) + sources.parse_ghsa(GHSA))
        picked = engine.select(fs, {"filter": {"min_score": 40}})
        keys = [f.key for f in picked]
        self.assertEqual(keys[0], "CVE-2026-1111")  # viral + KEV + ransomware wins
        self.assertEqual(picked[0].sources, {"cvemon", "cisa_kev"})
        self.assertIn("CVE-2026-3333", keys)
        self.assertNotIn("CVE-2026-2222", keys)  # low hype, nothing else
        self.assertNotIn("GHSA-bbbb", keys)

    def test_watchlist(self):
        fs = sources.parse_ghsa(GHSA) + sources.parse_kev(KEV, 7, NOW)
        picked = engine.select(fs, {"filter": {"min_score": 0, "mode": "watchlist", "watchlist": ["express"]}})
        self.assertEqual([f.key for f in picked], ["CVE-2026-3333"])

    def test_slack_payload(self):
        fs = engine.select(sources.parse_kev(KEV, 7, NOW), {"filter": {"min_score": 0}})
        with mock.patch("secalerts.http.post_json") as post:
            slack.send("https://hooks.slack.com/x", fs)
        payload = post.call_args[0][1]
        self.assertIn("CVE-2026-1111", payload["text"])
        self.assertIn("exploited in the wild", json.dumps(payload["blocks"]))

    def test_slack_link_injection(self):
        from secalerts.models import Finding
        f = Finding(key="x", title="<!channel> hi", url="https://e.com/a|<!here>",
                    links={"rss": "javascript:alert(1)"})
        text = json.dumps(slack.format_blocks([f]))
        self.assertNotIn("<!channel>", text)
        self.assertNotIn("<!here>", text)
        self.assertNotIn("javascript:", text)

    def test_state(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            s = State(f"{d}/s.json")
            s.mark("CVE-1")
            s.save()
            self.assertFalse(State(f"{d}/s.json").is_new("CVE-1"))

    def test_source_failure_isolated(self):
        with mock.patch.object(sources, "fetch_cvemon", side_effect=OSError("down")), \
             mock.patch.object(sources, "fetch_kev", return_value=sources.parse_kev(KEV, 7, NOW)):
            fs = sources.collect({"sources": {"github": False, "nvd": False}})
        self.assertEqual(len(fs), 1)


if __name__ == "__main__":
    unittest.main()
