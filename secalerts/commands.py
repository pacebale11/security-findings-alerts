"""Logic behind the Slack slash commands. No Slack dependency here, so it is easy to test.

/cve <CVE-ID>     everything we know about one CVE
/trending [N]     top N findings right now (default 10)
"""
from __future__ import annotations

import logging
import re
import time
from typing import Callable

from . import engine, http, slack, sources
from .models import Finding

log = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"

_cache: dict[str, tuple[float, object]] = {}


def cached(key: str, ttl: int, fn: Callable[[], object]):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    _cache[key] = (time.time(), val)
    return val


# ------------------------------------------------------------- lookups ---
def parse_nvd(data: dict) -> Finding | None:
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    c = vulns[0]["cve"]
    cve = c["id"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss = sev = None
    metrics = c.get("metrics", {})
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(k):
            d = metrics[k][0].get("cvssData", {})
            cvss = d.get("baseScore")
            sev = (d.get("baseSeverity") or metrics[k][0].get("baseSeverity") or "").lower() or None
            break
    url = f"https://nvd.nist.gov/vuln/detail/{cve}"
    return Finding(key=cve, cve=cve, title=cve, url=url, summary=desc[:500], sources={"nvd"},
                   cvss=cvss, severity=sev, published=c.get("published"), links={"nvd": url})


def _kev_all() -> list[Finding]:
    return cached("kev_all", 3600, lambda: sources.parse_kev(http.get_json(sources.KEV_JSON), since_days=100000))


def _trending() -> list[Finding]:
    return cached("cvemon", 600, lambda: sources.fetch_cvemon())


def lookup_cve(cve: str, fetchers: dict[str, Callable[[], list[Finding]]] | None = None) -> Finding | None:
    """Merge what NVD, CISA KEV, GitHub and cvemon say about one CVE."""
    cve = cve.upper()
    fetchers = fetchers or {
        "nvd": lambda: [f for f in [parse_nvd(http.get_json(NVD_API.format(cve)))] if f],
        "kev": lambda: [f for f in _kev_all() if f.key == cve],
        "github": lambda: sources.parse_ghsa(
            http.get_json(f"{sources.GHSA_API}?cve_id={cve}", http.github_headers())),
        "cvemon": lambda: [f for f in _trending() if f.key == cve],
    }
    found: list[Finding] = []
    for name, fn in fetchers.items():
        try:
            found += fn()
        except Exception as e:
            log.warning("lookup %s via %s failed: %s", cve, name, e)
    merged = [f for f in engine.merge(found) if f.key == cve]
    if not merged:
        return None
    f = merged[0]
    f.score = engine.score(f)
    return f


# -------------------------------------------------------------- replies ---
CVE_ARG = re.compile(r"^\s*(CVE-\d{4}-\d{4,})\s*$", re.I)


def handle_cve(text: str, lookup=lookup_cve) -> dict:
    m = CVE_ARG.match(text or "")
    if not m:
        return {"response_type": "ephemeral", "text": "Usage: `/cve CVE-2025-29927`"}
    f = lookup(m.group(1))
    if f is None:
        return {"response_type": "ephemeral", "text": f"Nothing found for {m.group(1).upper()} yet."}
    verdict = []
    verdict.append(":rotating_light: Exploited in the wild (CISA KEV)" if f.in_kev else "Not in CISA KEV")
    verdict.append(f":fire: Trending now (hype {f.hype:.0f})" if "cvemon" in f.sources else "Not trending on social media")
    blocks = slack.format_blocks([f])[1:2]  # the finding section without header/divider
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": "  ·  ".join(verdict)}]})
    return {"response_type": "in_channel", "text": f"{f.cve}: {f.title}", "blocks": blocks}


def handle_trending(text: str, collect=None, cfg: dict | None = None) -> dict:
    try:
        n = max(1, min(int((text or "10").strip() or 10), 20))
    except ValueError:
        return {"response_type": "ephemeral", "text": "Usage: `/trending` or `/trending 5`"}
    cfg = cfg or {}
    collect = collect or (lambda: cached("collect", 600, lambda: sources.collect(cfg)))
    sel_cfg = {**cfg, "filter": {**cfg.get("filter", {}), "min_score": 0, "max_per_run": n}}
    picked = engine.select(list(collect()), sel_cfg)
    if not picked:
        return {"response_type": "ephemeral", "text": "No findings right now."}
    blocks = slack.format_blocks(picked)
    blocks[0]["text"]["text"] = f"Top {len(picked)} security findings right now"
    return {"response_type": "in_channel", "text": f"Top {len(picked)} security findings", "blocks": blocks}
