import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import commands, sources  # noqa: E402
from tests.test_core import FIX, GHSA, KEV, NOW  # noqa: E402

NVD = {"vulnerabilities": [{"cve": {
    "id": "CVE-2026-1111", "published": "2026-12-01T00:00:00",
    "descriptions": [{"lang": "en", "value": "RCE in Example Gateway"}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]}


class CommandTests(unittest.TestCase):
    def fetchers(self, cve):
        return {
            "nvd": lambda: [commands.parse_nvd(NVD)],
            "kev": lambda: [f for f in sources.parse_kev(KEV, 7, NOW) if f.key == cve],
            "cvemon": lambda: [f for f in sources.parse_rss((FIX / "cvemon.xml").read_bytes(), "cvemon")
                               if f.key == cve],
        }

    def test_lookup_merges_sources(self):
        f = commands.lookup_cve("cve-2026-1111", self.fetchers("CVE-2026-1111"))
        self.assertEqual(f.sources, {"nvd", "cisa_kev", "cvemon"})
        self.assertTrue(f.in_kev)
        self.assertEqual(f.cvss, 9.8)
        self.assertEqual(f.title, "Example Gateway RCE")

    def test_handle_cve(self):
        lookup = lambda c: commands.lookup_cve(c, self.fetchers(c.upper()))  # noqa: E731
        r = commands.handle_cve(" CVE-2026-1111 ", lookup)
        self.assertEqual(r["response_type"], "in_channel")
        self.assertIn("Exploited in the wild", str(r["blocks"]))
        self.assertIn("Usage", commands.handle_cve("hello", lookup)["text"])

    def test_handle_cve_not_found(self):
        r = commands.handle_cve("CVE-2026-9999", lambda c: None)
        self.assertIn("Nothing found", r["text"])

    def test_handle_trending(self):
        data = sources.parse_kev(KEV, 7, NOW) + sources.parse_ghsa(GHSA)
        r = commands.handle_trending("1", collect=lambda: data)
        self.assertIn("Top 1", r["text"])
        self.assertIn("Usage", commands.handle_trending("abc", collect=lambda: data)["text"])


if __name__ == "__main__":
    unittest.main()
