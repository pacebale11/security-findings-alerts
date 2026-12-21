import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secalerts import __main__ as cli  # noqa: E402
from secalerts.models import Finding  # noqa: E402


def findings(n):
    return [Finding(key=f"CVE-2026-{1000 + i}", cve=f"CVE-2026-{1000 + i}", title=f"t{i}", url="https://e.com",
                    sources={"cisa_kev"}, in_kev=True, cvss=9.0 - i * 0.01) for i in range(n)]


class CapTests(unittest.TestCase):
    def test_already_sent_findings_do_not_use_up_the_cap(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "c.toml"
            cfg.write_text(f'state_file = "{d}/seen.json"\n[filter]\nmin_score = 0\nmax_per_run = 3\n')
            # the 3 top-ranked were sent yesterday
            Path(d, "seen.json").write_text(json.dumps({f"CVE-2026-{1000 + i}": 1e12 for i in range(3)}))
            sent = []
            with mock.patch("secalerts.sources.collect", return_value=findings(6)), \
                 mock.patch("secalerts.slack.send", side_effect=lambda url, fs: sent.extend(fs)), \
                 mock.patch.dict("os.environ", {"SLACK_WEBHOOK_URL": "https://hooks.slack.com/x"}, clear=False):
                cli.main(["--config", str(cfg)])
            self.assertEqual([f.key for f in sent], ["CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005"])


if __name__ == "__main__":
    unittest.main()
