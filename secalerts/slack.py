"""Slack Incoming Webhook notifier (Block Kit)."""
from __future__ import annotations

from . import http
from .models import Finding

SOURCE_LABEL = {"cvemon": "Trending", "cisa_kev": "CISA KEV", "github": "GitHub", "rss": "RSS"}


def _badges(f: Finding) -> str:
    b = []
    if f.watch_hits:
        b.append(f":dart: your stack: {_esc(', '.join(f.watch_hits[:5]))}")
    if f.hype is not None and "cvemon" in f.sources:
        b.append(f":fire: hype {f.hype:.0f}")
    if f.in_kev:
        b.append(":rotating_light: exploited in the wild")
    if f.ransomware:
        b.append(":skull: ransomware")
    if f.severity:
        b.append(f"severity {f.severity}")
    if f.cvss:
        b.append(f"CVSS {f.cvss}")
    return "  ·  ".join(b)


def format_blocks(findings: list[Finding]) -> list[dict]:
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"Security findings: {len(findings)} new"}}
    ]
    for f in findings:
        url = _url(f.url)
        title = f.title if f.cve is None or f.cve in f.title else f"{f.cve}: {f.title}"
        links = " | ".join(f"<{_url(u)}|{SOURCE_LABEL.get(s, s)}>" for s, u in sorted(f.links.items()) if _url(u))
        head = f"<{url}|{_esc(title)[:200]}>" if url else _esc(title)[:200]
        text = f"*{head}*  (score {f.score:.0f})\n{_badges(f)}"
        if f.summary:
            text += f"\n{_esc(f.summary)[:280]}"
        if f.products:
            text += f"\n_Affects:_ {_esc(', '.join(sorted(f.products))[:150])}"
        if links:
            text += f"\n{links}"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
        blocks.append({"type": "divider"})
    return blocks[:50]  # Slack limit


def _url(u: str) -> str:
    """Only http(s) links, and nothing that can break out of Slack's <url|text> syntax."""
    u = (u or "").strip()
    if not u.lower().startswith(("https://", "http://")):
        return ""
    return u.replace("<", "%3C").replace(">", "%3E").replace("|", "%7C").replace(" ", "%20")


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def send(webhook_url: str, findings: list[Finding]) -> None:
    for i in range(0, len(findings), 20):
        chunk = findings[i : i + 20]
        fallback = ", ".join(f.cve or f.key for f in chunk)
        http.post_json(webhook_url, {"text": f"New security findings: {fallback}", "blocks": format_blocks(chunk)})
