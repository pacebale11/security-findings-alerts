"""Merge, score and filter findings."""
from __future__ import annotations

from . import deps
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
    w = {"hype": 0.5, "trending": 20, "kev": 30, "ransomware": 10, "multi_source": 5, "watchlist": 25,
         **(weights or {})}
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
    if f.watch_hits:
        s += w["watchlist"]  # touches your own dependencies
    return round(s, 1)


def select(findings: list[Finding], cfg: dict, watch: deps.Watch | None = None) -> list[Finding]:
    """Score and filter. Findings that touch your watchlist or dependency files get
    `watch_hits` and a score bonus; with mode = "watchlist" they are the only ones kept."""
    fcfg = cfg.get("filter", {})
    min_score = fcfg.get("min_score", 30)
    mode = fcfg.get("mode", "all")  # "all" or "watchlist"
    if watch is None:
        watch = deps.from_config(cfg)
    out = []
    for f in merge(findings):
        f.watch_hits = watch.hits(f) if watch else []
        f.score = score(f, cfg.get("weights"))
        if f.score < min_score:
            continue
        if mode == "watchlist" and not f.watch_hits:
            continue
        out.append(f)
    out.sort(key=lambda f: f.score, reverse=True)
    return out[: fcfg.get("max_per_run", 15)]
