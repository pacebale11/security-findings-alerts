import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import engine, sources  # noqa: E402


def nvd_item(cve, score, sev, key="cvssMetricV40", status="Awaiting Analysis", cpe=None):
    c = {"id": cve, "published": "2026-12-22T21:18:00.000", "vulnStatus": status,
         "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": f"Flaw in {cve}"}],
         "metrics": {key: [{"cvssData": {"baseScore": score, "baseSeverity": sev}}]}}
    if cpe:
        c["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": cpe}]}]}]
    return {"cve": c}


class NvdTests(unittest.TestCase):
    def test_parse_cvss4_only(self):
        data = {"vulnerabilities": [nvd_item("CVE-2026-142621", 9.2, "CRITICAL",
                                             cpe="cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*")]}
        [f] = sources.parse_nvd(data)
        self.assertEqual((f.key, f.cvss, f.severity), ("CVE-2026-142621", 9.2, "critical"))
        self.assertEqual(f.sources, {"nvd"})
        self.assertEqual(f.products, {"grafana"})
        self.assertEqual(f.summary, "Flaw in CVE-2026-142621")
        self.assertEqual(f.links, {"nvd": "https://nvd.nist.gov/vuln/detail/CVE-2026-142621"})
        # a critical NVD-only finding clears the default min_score of 15
        self.assertGreaterEqual(engine.score(f), 40)

    def test_parse_skips_rejected_and_bad_ids(self):
        data = {"vulnerabilities": [nvd_item("CVE-2026-1", 9.8, "CRITICAL", status="Rejected"),
                                    nvd_item("<script>", 9.8, "CRITICAL")]}
        self.assertEqual(sources.parse_nvd(data), [])

    def test_fetch_pages_and_keeps_only_critical(self):
        calls = []
        pages = [
            [nvd_item("CVE-2026-1001", 9.2, "CRITICAL"),                         # vendor CVSS 4.0 only
             nvd_item("CVE-2026-1004", 8.1, "HIGH")],
            [nvd_item("CVE-2026-1003", 9.8, "CRITICAL", key="cvssMetricV31"),
             nvd_item("CVE-2026-1005", 5.0, "MEDIUM", key="cvssMetricV31")],
        ]

        def fake(url, headers=None, timeout=30):
            calls.append(url)
            page = 0 if "startIndex=0" in url else 1
            return {"resultsPerPage": 2, "totalResults": 4, "vulnerabilities": pages[page]}

        with mock.patch.object(sources.http, "get_json", side_effect=fake), \
                mock.patch.object(sources.time, "sleep"):
            got = sources.fetch_nvd(7)
        self.assertEqual(sorted(f.key for f in got), ["CVE-2026-1001", "CVE-2026-1003"])
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("pubStartDate=" in u and "pubEndDate=" in u and "Severity" not in u for u in calls))


class GithubWindowTests(unittest.TestCase):
    def test_cvss4_score_is_read(self):
        a = {"cvss": {"score": None}, "cvss_severities": {"cvss_v3": {"score": None},
                                                         "cvss_v4": {"score": 9.2}}}
        self.assertEqual(sources.ghsa_cvss(a), 9.2)
        self.assertIsNone(sources.ghsa_cvss({"cvss": {"score": 0}}))

    def test_late_review_is_kept(self):
        items = [
            {"ghsa_id": "new", "published_at": "2026-12-26T00:00:00Z"},
            {"ghsa_id": "late", "published_at": "2026-12-10T00:00:00Z", "github_reviewed_at": "2026-12-25T09:00:00Z"},
            {"ghsa_id": "old-edit", "published_at": "2025-01-01T00:00:00Z", "github_reviewed_at": "2025-01-02T00:00:00Z"},
        ]
        kept = [a["ghsa_id"] for a in sources.recent_ghsa(items, "2026-12-24")]
        self.assertEqual(kept, ["new", "late"])

    def test_fetch_uses_updated_filter(self):
        urls = []
        with mock.patch.object(sources.http, "get_json", side_effect=lambda u, h=None: urls.append(u) or []):
            sources.fetch_github(3, "high")
        self.assertTrue(all("updated=%3E%3D" in u and "published=" not in u for u in urls))


if __name__ == "__main__":
    unittest.main()
