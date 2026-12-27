"""Static public web page of recent findings (for GitHub Pages or any static host).

Everything here comes from public feeds, so treat it as untrusted:
- all text is HTML-escaped, and only http(s) links are kept;
- the page loads only its own small search script (app.js), never builds HTML from feed data
  in it, and ships a strict Content-Security-Policy;
- only finding data is written: no config, webhook or token ever reaches the output.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .models import Finding

CVE_FULL = re.compile(r"CVE-\d{4}-\d{4,}")
SOURCE_LABEL = {"cvemon": "Trending", "cisa_kev": "CISA KEV", "github": "GitHub", "nvd": "NVD", "rss": "RSS"}
KEEP_DAYS = 90
MAX_ROWS = 1500
STAMP = "%Y-%m-%dT%H:%M:%SZ"
STAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

# Only our own stylesheet and our own search script (app.js); no inline code, nothing external.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
SEVERITIES = ("critical", "high", "medium", "moderate", "low")


# ------------------------------------------------------------- history ---
def safe_url(u: str | None) -> str:
    """Return the URL only if it is a plain http(s) URL with a host, else ''."""
    u = (u or "").strip()
    if not u or any(c in u for c in "\x00\r\n\t "):
        return ""
    try:
        parts = urlsplit(u)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    return u


def to_record(f: Finding, now: str) -> dict:
    return {
        "key": f.key,
        "cve": f.cve if f.cve and CVE_FULL.fullmatch(f.cve) else None,
        "title": f.title[:300],
        "url": safe_url(f.url),
        "summary": f.summary[:600],
        "score": f.score,
        "exploited": f.in_kev,
        "ransomware": f.ransomware,
        "trending": "cvemon" in f.sources,
        "hype": f.hype if "cvemon" in f.sources else None,
        "severity": (f.severity or "").lower() or None,
        "cvss": f.cvss,
        "products": sorted(f.products)[:10],
        "sources": sorted(f.sources),
        "links": {s: safe_url(u) for s, u in sorted(f.links.items()) if safe_url(u)},
        "first_seen": now,
        "last_seen": now,
        "exploited_at": None,
        "fixed_in": _clean_fixes(f.fixed_in),
        "advisory": safe_url(f.advisory),
    }


def _clean_fixes(d) -> dict[str, str]:
    if not isinstance(d, dict):
        return {}
    out = {}
    for k, v in list(d.items())[:10]:
        if isinstance(k, str) and k and isinstance(v, str):
            out[k[:120]] = v[:64]
    return out


def _str(v, n: int) -> str:
    return v[:n] if isinstance(v, str) else ""


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def clean_record(r) -> dict | None:
    """Re-validate a stored record (history file or a previously published findings.json).

    Anything that is not the expected type is dropped, links are re-checked, so an
    edited or corrupted archive can't smuggle markup or bad links into the page."""
    if not isinstance(r, dict) or not _str(r.get("key"), 200):
        return None
    stamp = lambda k: r.get(k) if isinstance(r.get(k), str) and STAMP_RE.fullmatch(r.get(k)) else None
    first, last = stamp("first_seen"), stamp("last_seen")
    if not first or not last:
        return None
    cve = r.get("cve") if isinstance(r.get("cve"), str) and CVE_FULL.fullmatch(r.get("cve")) else None
    sev = r.get("severity") if r.get("severity") in SEVERITIES else None
    links = r.get("links") if isinstance(r.get("links"), dict) else {}
    return {
        "key": _str(r["key"], 200),
        "cve": cve,
        "title": _str(r.get("title"), 300),
        "url": safe_url(_str(r.get("url"), 2000)),
        "summary": _str(r.get("summary"), 600),
        "score": _num(r.get("score")) or 0.0,
        "exploited": r.get("exploited") is True,
        "ransomware": r.get("ransomware") is True,
        "trending": r.get("trending") is True,
        "hype": _num(r.get("hype")),
        "severity": sev,
        "cvss": _num(r.get("cvss")),
        "products": [_str(p, 200) for p in (r.get("products") or [])[:10] if isinstance(p, str)],
        "sources": [_str(p, 40) for p in (r.get("sources") or [])[:10] if isinstance(p, str)],
        "links": {_str(k, 40): safe_url(_str(u, 2000)) for k, u in list(links.items())[:10]
                  if isinstance(k, str) and safe_url(_str(u, 2000))},
        "first_seen": first,
        "last_seen": last,
        "exploited_at": stamp("exploited_at"),
        "fixed_in": _clean_fixes(r.get("fixed_in")),
        "advisory": safe_url(_str(r.get("advisory"), 500)),
    }


def load_records(data) -> list[dict]:
    """Accept a history list or a published findings.json ({"findings": [...]})."""
    if isinstance(data, dict):
        data = data.get("findings")
    if not isinstance(data, list):
        return []
    return [c for c in (clean_record(r) for r in data[: MAX_ROWS * 2]) if c]


def update_history(path: str | Path, findings: list[Finding], now: datetime | None = None,
                   seed: list[dict] | None = None, keep_days: int = KEEP_DAYS) -> list[dict]:
    """Merge this run's findings into the archive and return records, newest first.

    - first_seen never changes; last_seen is the last run that still listed it.
    - exploited / ransomware are sticky: once CISA lists a CVE it stays marked, and
      exploited_at records when that happened if it was after the finding first appeared.
    - records not listed for keep_days are dropped.
    - seed (e.g. the live site's findings.json) fills in when the local archive is missing.
    """
    path = Path(path)
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime(STAMP)
    hist: dict[str, dict] = {}
    if path.exists():
        try:
            hist = {r["key"]: r for r in load_records(json.loads(path.read_text()))}
        except (json.JSONDecodeError, OSError):
            hist = {}
    if not hist and seed:
        hist = {r["key"]: r for r in seed}
    for f in findings:
        rec = to_record(f, stamp)
        old = hist.get(f.key)
        if old:
            rec["first_seen"] = old["first_seen"]
            for k in ("cve", "url", "summary", "severity", "cvss", "hype", "products"):
                if not rec.get(k) and old.get(k):
                    rec[k] = old[k]  # keep details an earlier source gave
            if (rec["title"] in ("", f.key)) and old.get("title"):
                rec["title"] = old["title"]
            rec["links"] = {**old.get("links", {}), **rec["links"]}
            fixes = dict(old.get("fixed_in") or {})
            for pkg, ver in rec["fixed_in"].items():
                if ver or pkg not in fixes:
                    fixes[pkg] = ver
            rec["fixed_in"] = dict(list(fixes.items())[:10])
            rec["advisory"] = rec["advisory"] or old.get("advisory", "")
            rec["sources"] = sorted(set(old.get("sources", [])) | set(rec["sources"]))
            rec["score"] = max(rec["score"], old.get("score", 0))
            rec["ransomware"] = rec["ransomware"] or old.get("ransomware", False)
            rec["exploited_at"] = old.get("exploited_at")
            if rec["exploited"] and not old.get("exploited") and not rec["exploited_at"]:
                rec["exploited_at"] = stamp  # newly confirmed exploited since we first saw it
            rec["exploited"] = rec["exploited"] or old.get("exploited", False)
        hist[f.key] = rec
    cutoff = (now - timedelta(days=keep_days)).strftime(STAMP)
    records = [r for r in hist.values() if r.get("last_seen", "") >= cutoff]
    records.sort(key=lambda r: (r.get("first_seen", ""), r.get("score", 0)), reverse=True)
    records = records[:MAX_ROWS]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records, indent=1))
    return records


# -------------------------------------------------------------- render ---
def _e(s) -> str:
    return html.escape(str(s), quote=True)


def _a(url: str, text: str, cls: str = "") -> str:
    url = safe_url(url)
    if not url:
        return _e(text)
    c = f' class="{cls}"' if cls else ""
    return f'<a{c} href="{_e(url)}" rel="noopener noreferrer nofollow" target="_blank">{_e(text)}</a>'


def _is_critical(r: dict) -> bool:
    cvss = r.get("cvss")
    return r.get("severity") == "critical" or (isinstance(cvss, (int, float)) and cvss >= 9)


def _score_class(score: float) -> str:
    return "hot" if score >= 60 else "warm" if score >= 35 else "mild"


ACTIVE_HOURS = 12  # "active" = listed by the latest (daily) run


def _is_active(r: dict, generated: str) -> bool:
    """Listed by the latest run (vs. only in the archive)."""
    try:
        gen = datetime.strptime(generated, STAMP)
        last = datetime.strptime(r.get("last_seen", ""), STAMP)
    except ValueError:
        return False
    return gen - last <= timedelta(hours=ACTIVE_HOURS)


def _day(stamp: str) -> str:
    try:
        return datetime.strptime(stamp, STAMP).strftime("%b %d").replace(" 0", " ")
    except (TypeError, ValueError):
        return ""


def _row(r: dict, generated: str = "") -> str:
    active = _is_active(r, generated)
    cve = r.get("cve")
    main_url = safe_url(r.get("url")) or (f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "")
    ident = cve or r.get("key", "")
    badges = []
    if r.get("exploited"):
        since = _day(r.get("exploited_at") or "")
        label = f"Exploited since {since}" if since else "Exploited"
        tip = ("Added to CISA Known Exploited Vulnerabilities after it first appeared here" if since
               else "Listed in CISA Known Exploited Vulnerabilities")
        badges.append(f'<span class="badge kev" title="{_e(tip)}">{_e(label)}</span>')
    if r.get("ransomware"):
        badges.append('<span class="badge ransom" title="Known use in ransomware campaigns">Ransomware</span>')
    if r.get("trending") and active:
        hype = r.get("hype")
        label = f"Trending {hype:.0f}" if isinstance(hype, (int, float)) else "Trending"
        badges.append(f'<span class="badge trend" title="Trending on social media (cvemon hype score)">{_e(label)}</span>')
    elif r.get("trending"):
        badges.append('<span class="badge past" title="Was trending on social media, no longer on the list">Was trending</span>')
    sev = r.get("severity")
    if sev in SEVERITIES:
        badges.append(f'<span class="badge sev-{_e(sev)}">{_e(sev.capitalize())}</span>')
    cvss = r.get("cvss")
    cvss_txt = f"{cvss:.1f}" if isinstance(cvss, (int, float)) else "–"

    links = [_a(u, SOURCE_LABEL.get(s, s)) for s, u in r.get("links", {}).items()]
    if cve and "nvd" not in r.get("links", {}):
        links.append(_a(f"https://nvd.nist.gov/vuln/detail/{cve}", "NVD"))
    title = r.get("title", "")
    if cve and title.startswith(cve):
        title = title[len(cve):].lstrip(" :-–") or title
    summary = r.get("summary", "")
    products = ", ".join(r.get("products", []))
    fixes = r.get("fixed_in") or {}
    fixed = [f"{p} {v}" for p, v in sorted(fixes.items()) if v][:4]
    unfixed = [p for p, v in sorted(fixes.items()) if not v][:3]
    fix_html = ""
    if fixed:
        fix_html += f'<div class="fix ok">Fixed in {_e(", ".join(fixed))}</div>'
    if unfixed:
        fix_html += f'<div class="fix none">No fix yet: {_e(", ".join(unfixed))}</div>'
    if not fix_html and safe_url(r.get("advisory")):
        fix_html = f'<div class="fix">{_a(r["advisory"], "Vendor advisory")} <span class="muted">(fix and workarounds)</span></div>'
    detail = ""
    if summary or products:
        detail = '<details><summary>Details</summary>'
        if summary:
            detail += f"<p>{_e(summary)}</p>"
        if products:
            detail += f'<p class="muted">Affects: {_e(products)}</p>'
        detail += "</details>"
    seen = r.get("first_seen", "")
    # Plain-text search index and filter flags for app.js (attribute-escaped).
    search = " ".join([ident, r.get("title", ""), summary, products, *r.get("sources", []), *fixed]).lower()
    if fixed:
        flags_fix = ["fixed"]
    elif fix_html:
        flags_fix = ["advisory"]
    else:
        flags_fix = []
    flags = [k for k in ("exploited", "ransomware") if r.get(k)]
    if r.get("trending") and active:
        flags.append("trending")
    if _is_critical(r):
        flags.append("critical")
    if active:
        flags.append("active")
    flags += flags_fix
    last = r.get("last_seen", "")
    seen_cell = f'<time datetime="{_e(seen)}">{_e(seen[:16].replace("T", " "))}</time>'
    if not active and _day(last):
        seen_cell += f'<div class="last">last listed {_e(_day(last))}</div>'
    sev_attr = sev if sev in SEVERITIES else ""
    return (
        f'<tr{"" if active else " class=past"} data-search="{_e(search[:2000])}" data-flags="{_e(" ".join(flags))}" '
        f'data-sev="{_e(sev_attr)}" data-score="{r.get("score", 0):.0f}">'
        f'<td class="id">{_a(main_url, ident, "cve")}</td>'
        f'<td class="title"><div>{_e(title)}</div>{fix_html}{detail}</td>'
        f'<td class="num"><span class="score {_score_class(r.get("score", 0))}">{r.get("score", 0):.0f}</span></td>'
        f'<td class="num">{_e(cvss_txt)}</td>'
        f'<td class="badges">{"".join(badges) or "<span class=muted>–</span>"}</td>'
        f'<td class="links">{" · ".join(links)}</td>'
        f'<td class="seen">{seen_cell}</td>'
        "</tr>"
    )


def render_html(records: list[dict], generated: str, repo_url: str = "") -> str:
    total = len(records)
    active = sum(1 for r in records if _is_active(r, generated))
    exploited = sum(1 for r in records if r.get("exploited"))
    trending = sum(1 for r in records if r.get("trending") and _is_active(r, generated))
    critical = sum(1 for r in records if _is_critical(r))
    rows = "\n".join(_row(r, generated) for r in records) or (
        '<tr><td colspan="7" class="empty">No findings yet. The next run will fill this in.</td></tr>')
    repo_link = _a(repo_url, "Source on GitHub") if safe_url(repo_url) else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<title>Security findings: what's viral and exploited right now</title>
<meta name="description" content="Recent trending and actively exploited vulnerabilities, merged from cvemon, CISA KEV and GitHub advisories. Updated daily.">
<link rel="stylesheet" href="style.css">
<script src="app.js" defer></script>
</head>
<body>
<header>
  <div class="wrap">
    <h1>Security findings</h1>
    <p class="lede">Vulnerabilities people are talking about and attackers are using, merged from
    <a href="https://cvemon.intruder.io/" rel="noopener noreferrer" target="_blank">cvemon</a>,
    <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener noreferrer" target="_blank">CISA KEV</a> and
    <a href="https://github.com/advisories" rel="noopener noreferrer" target="_blank">GitHub advisories</a>,
    scored and refreshed daily. Findings stay in the archive for {KEEP_DAYS} days after a source
    last listed them.</p>
    <p class="meta">Updated <time datetime="{_e(generated)}">{_e(generated[:16].replace("T", " "))} UTC</time>
    {"· " + repo_link if repo_link else ""} · <a href="findings.json">JSON</a></p>
  </div>
</header>
<main class="wrap">
  <section class="stats" aria-label="Summary">
    <div class="stat"><span class="n">{active}</span><span class="l">active now</span></div>
    <div class="stat"><span class="n">{total}</span><span class="l">past {KEEP_DAYS} days</span></div>
    <div class="stat kev"><span class="n">{exploited}</span><span class="l">exploited in the wild</span></div>
    <div class="stat trend"><span class="n">{trending}</span><span class="l">trending now</span></div>
    <div class="stat crit"><span class="n">{critical}</span><span class="l">critical</span></div>
  </section>
  <div class="controls" id="controls" hidden>
    <input id="q" type="search" placeholder="Search CVE, product, vendor, keyword..." aria-label="Search findings" autocomplete="off" spellcheck="false" maxlength="200">
    <div class="chips" role="group" aria-label="Filters">
      <select id="view" aria-label="Time range">
        <option value="active">Active now</option><option value="all">Past {KEEP_DAYS} days</option>
      </select>
      <label class="chip kev"><input type="checkbox" value="exploited"> Exploited</label>
      <label class="chip trend"><input type="checkbox" value="trending"> Trending</label>
      <label class="chip ransom"><input type="checkbox" value="ransomware"> Ransomware</label>
      <label class="chip crit"><input type="checkbox" value="critical"> Critical</label>
      <label class="chip fixok"><input type="checkbox" value="fixed"> Has fix</label>
      <select id="sev" aria-label="Minimum severity">
        <option value="">Any severity</option><option value="critical">Critical</option>
        <option value="high">High and up</option><option value="medium">Medium and up</option>
      </select>
      <select id="sort" aria-label="Sort">
        <option value="new">Newest first</option><option value="score">Highest score</option>
      </select>
      <button type="button" id="reset">Clear</button>
    </div>
    <p class="count muted" id="count" aria-live="polite"></p>
  </div>
  <div class="table-wrap">
  <table>
    <thead><tr>
      <th scope="col">ID</th><th scope="col">Finding</th><th scope="col" class="num">Score</th>
      <th scope="col" class="num">CVSS</th><th scope="col">Signals</th><th scope="col">Sources</th>
      <th scope="col">First seen (UTC)</th>
    </tr></thead>
    <tbody id="rows">
{rows}
    </tbody>
  </table>
  </div>
  <p class="muted foot">Score: trending +20, cvemon hype × 0.5, exploited +30, ransomware +10,
  severity critical/high +25/+15, CVSS ≥ 9 +15. Data comes from public feeds and is shown as is.</p>
</main>
</body>
</html>
"""


STYLE = """:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e;--link:#58a6ff;
--red:#f85149;--orange:#f0883e;--yellow:#d29922;--purple:#bc8cff;--green:#3fb950}
@media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f8fa;--line:#d0d7de;--fg:#1f2328;--muted:#59636e;
--link:#0969da;--red:#cf222e;--orange:#bc4c00;--yellow:#9a6700;--purple:#8250df;--green:#1a7f37}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1200px;margin:0 auto;padding:0 20px}
header{border-bottom:1px solid var(--line);padding:32px 0 20px;background:var(--panel)}
h1{margin:0 0 8px;font-size:28px;letter-spacing:-.01em}
.lede{margin:0 0 8px;max-width:760px;color:var(--fg)}
.meta,.muted{color:var(--muted)}.meta{font-size:13px;margin:0}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:24px 0}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.stat .n{display:block;font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}
.stat .l{color:var(--muted);font-size:13px}
.stat.kev .n{color:var(--red)}.stat.trend .n{color:var(--orange)}.stat.crit .n{color:var(--purple)}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:var(--panel);font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--panel)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.id{white-space:nowrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
td.title{min-width:280px}
td.seen,td.links{white-space:nowrap;font-size:13px}td.seen{color:var(--muted)}
.score{display:inline-block;min-width:34px;padding:1px 8px;border-radius:999px;font-weight:600;text-align:center}
.score.hot{background:color-mix(in srgb,var(--red) 20%,transparent);color:var(--red)}
.score.warm{background:color-mix(in srgb,var(--orange) 20%,transparent);color:var(--orange)}
.score.mild{background:color-mix(in srgb,var(--muted) 18%,transparent);color:var(--muted)}
.badges{min-width:150px}
.badge{display:inline-block;margin:0 4px 4px 0;padding:1px 8px;border-radius:999px;font-size:12px;
border:1px solid currentColor;white-space:nowrap}
.badge.kev{color:var(--red)}.badge.ransom{color:var(--purple)}.badge.trend{color:var(--orange)}
.badge.sev-critical{color:var(--purple)}.badge.sev-high{color:var(--red)}
.badge.sev-medium,.badge.sev-moderate{color:var(--yellow)}.badge.sev-low{color:var(--green)}
details summary{cursor:pointer;color:var(--muted);font-size:13px;margin-top:4px}
details p{margin:6px 0 0;font-size:13px}
.empty{text-align:center;color:var(--muted);padding:40px}
.controls{margin:0 0 14px}
.controls input[type=search]{width:100%;padding:10px 14px;font:inherit;color:var(--fg);background:var(--panel);
border:1px solid var(--line);border-radius:10px;outline:none}
.controls input[type=search]:focus{border-color:var(--link)}
.chips{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px}
.chip{display:inline-flex;gap:6px;align-items:center;padding:4px 12px;border:1px solid var(--line);border-radius:999px;
font-size:13px;cursor:pointer;user-select:none}
.chip input{margin:0;accent-color:currentColor}
.chip:has(input:checked){border-color:currentColor;background:color-mix(in srgb,currentColor 12%,transparent)}
.chip.kev{color:var(--red)}.chip.trend{color:var(--orange)}.chip.ransom{color:var(--purple)}.chip.crit{color:var(--purple)}
.chips select,.chips button{font:inherit;font-size:13px;color:var(--fg);background:var(--panel);border:1px solid var(--line);
border-radius:999px;padding:4px 10px;cursor:pointer}
.count{font-size:13px;margin:8px 0 0}
.badge.past{color:var(--muted)}
tr.past td.title>div{color:var(--muted)}
td.seen .last{font-size:12px;color:var(--muted)}
.fix{font-size:13px;margin-top:3px}.fix.ok{color:var(--green)}.fix.none{color:var(--yellow)}
.chip.fixok{color:var(--green)}
.foot{font-size:13px;margin:16px 0 40px}
"""


def write_site(outdir: str | Path, records: list[dict], generated: datetime | None = None,
               repo_url: str = "") -> None:
    """Write index.html, style.css and findings.json into outdir."""
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = (generated or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (out / "index.html").write_text(render_html(records, stamp, repo_url), encoding="utf-8")
    (out / "style.css").write_text(STYLE, encoding="utf-8")
    (out / "app.js").write_text(APP_JS, encoding="utf-8")
    public = {"generated": stamp, "findings": records}
    (out / "findings.json").write_text(json.dumps(public, indent=1), encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")


# Same-origin script: filters rows that the server already rendered and escaped.
# It never builds HTML; it only toggles `hidden`, reorders existing rows and sets textContent.
APP_JS = r"""(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const controls = $("controls"), q = $("q"), sev = $("sev"), sort = $("sort"), view = $("view"),
    count = $("count");
  const tbody = $("rows");
  if (!controls || !tbody) return;
  const rows = Array.from(tbody.querySelectorAll("tr[data-search]"));
  const order = rows.slice();
  const boxes = Array.from(controls.querySelectorAll(".chip input"));
  const rank = { low: 1, moderate: 2, medium: 2, high: 3, critical: 4 };
  const empty = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = 7; td.className = "empty";
  td.textContent = "No findings match these filters. Choose \u201cPast 90 days\u201d to search the archive.";
  empty.appendChild(td);

  function read() {
    const p = new URLSearchParams(location.hash.slice(1));
    q.value = (p.get("q") || "").slice(0, 200);
    const on = (p.get("f") || "").split(",");
    boxes.forEach((b) => { b.checked = on.includes(b.value); });
    if (["", "critical", "high", "medium"].includes(p.get("sev") || "")) sev.value = p.get("sev") || "";
    if (["new", "score"].includes(p.get("sort") || "new")) sort.value = p.get("sort") || "new";
    view.value = p.get("view") === "all" ? "all" : "active";
  }

  function write() {
    const p = new URLSearchParams();
    if (q.value.trim()) p.set("q", q.value.trim());
    const on = boxes.filter((b) => b.checked).map((b) => b.value);
    if (on.length) p.set("f", on.join(","));
    if (sev.value) p.set("sev", sev.value);
    if (sort.value !== "new") p.set("sort", sort.value);
    if (view.value === "all") p.set("view", "all");
    const h = p.toString();
    history.replaceState(null, "", h ? "#" + h : location.pathname + location.search);
  }

  function apply() {
    const terms = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    const need = boxes.filter((b) => b.checked).map((b) => b.value);
    const min = rank[sev.value] || 0;
    const activeOnly = view.value !== "all";
    let shown = 0;
    for (const r of rows) {
      const text = r.dataset.search || "";
      const flags = (r.dataset.flags || "").split(" ");
      const ok = terms.every((t) => text.includes(t))
        && need.every((f) => flags.includes(f))
        && (!min || (rank[r.dataset.sev] || 0) >= min)
        && (!activeOnly || flags.includes("active"));
      r.hidden = !ok;
      if (ok) shown++;
    }
    const list = sort.value === "score"
      ? rows.slice().sort((a, b) => Number(b.dataset.score) - Number(a.dataset.score))
      : order;
    for (const r of list) tbody.appendChild(r);
    if (!shown && rows.length) tbody.appendChild(empty); else empty.remove();
    const scope = activeOnly ? " active findings" : " findings from the " + view.options[1].text.toLowerCase();
    const pool = activeOnly
      ? rows.filter((r) => (r.dataset.flags || "").split(" ").includes("active")).length
      : rows.length;
    count.textContent = shown === pool ? shown + scope : "Showing " + shown + " of " + pool + scope;
    write();
  }

  read();
  controls.hidden = false;
  q.addEventListener("input", apply);
  [sev, sort, view, ...boxes].forEach((el) => el.addEventListener("change", apply));
  $("reset").addEventListener("click", () => {
    q.value = ""; sev.value = ""; sort.value = "new"; view.value = "active";
    boxes.forEach((b) => { b.checked = false; });
    apply(); q.focus();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== q) { e.preventDefault(); q.focus(); }
  });
  window.addEventListener("hashchange", () => { read(); apply(); });
  apply();
})();
"""
