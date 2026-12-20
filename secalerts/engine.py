"""Merge, score and filter findings."""
from __future__ import annotations

from .models import Finding

SEVERITY_POINTS = {"critical": 25, "high": 15, "moderate": 5, "medium": 5}


def merge(findings: list[Finding]) -> list[Finding]:
    by_key: dict[str, Finding] = {}
    for f in findings:
        if f.key in by_key:
            by_key[f.key].merge(f)
        else:
            by_key[f.key] = f
    return list(by_key.values())


def score(f: Finding, weights: dict | None = None) -> float:
    """0-100ish. Viral talk + proof of exploitation + severity."""
    w = {"hype": 0.5, "trending": 20, "kev": 30, "ransomware": 10, "multi_source": 5, **(weights or {})}
    s = 0.0
    if f.hype is not None:
        s += f.hype * w["hype"]
    if "cvemon" in f.sources:
        s += w["trending"]  # on cvemon's trending list at all
    if f.in_kev:
        s += w["kev"]
    if f.ransomware:
        s += w["ransomware"]
    s += SEVERITY_POINTS.get((f.severity or "").lower(), 0)
    if f.cvss:
        s += 15 if f.cvss >= 9 else 5 if f.cvss >= 7 else 0
    if len(f.sources) > 1:
        s += w["multi_source"] * (len(f.sources) - 1)
    return round(s, 1)


def matches_watchlist(f: Finding, watchlist: list[str]) -> bool:
    if not watchlist:
        return True
    hay = " ".join([f.title, f.summary, *f.products]).lower()
    return any(w.lower() in hay for w in watchlist)


def select(findings: list[Finding], cfg: dict) -> list[Finding]:
    fcfg = cfg.get("filter", {})
    min_score = fcfg.get("min_score", 30)
    watchlist = fcfg.get("watchlist", [])
    mode = fcfg.get("mode", "all")  # "all" or "watchlist"
    out = []
    for f in merge(findings):
        f.score = score(f, cfg.get("weights"))
        if f.score < min_score:
            continue
        if mode == "watchlist" and not matches_watchlist(f, watchlist):
            continue
        out.append(f)
    out.sort(key=lambda f: f.score, reverse=True)
    return out[: fcfg.get("max_per_run", 15)]
