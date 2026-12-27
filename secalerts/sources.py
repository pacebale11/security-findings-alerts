"""Fetchers for each source. Each returns a list of Finding.

The parse_* functions take raw data so they can be tested offline.
"""
from __future__ import annotations

import logging
import os
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from . import http
from .models import Finding

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
URL_RE = re.compile(r"https://[^\s;,<>\"']+")
VERSION_RE = re.compile(r"[\w.+:~-]{1,64}")
NOT_VENDOR = ("nvd.nist.gov", "cisa.gov", "www.cisa.gov")
HYPE_RE = re.compile(r"hype(?:\s*score)?\D{0,20}?(\d{1,3}(?:\.\d+)?)", re.I)

CVEMON_RSS = "https://cvemon.intruder.io/rss/cvetrends/latest"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_API = "https://api.github.com/advisories"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_RE = re.compile(r"cpe:2\.3:[aoh]:([^:]+):([^:]+):")


# ---------------------------------------------------------------- cvemon ---
def parse_rss(xml_bytes: bytes, source: str) -> list[Finding]:
    """Generic RSS 2.0 / Atom parser. Pulls CVE ids and an optional hype score."""
    root = ET.fromstring(xml_bytes)
    items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
    out: list[Finding] = []
    for it in items:
        title = _text(it, "title") or ""
        link = _text(it, "link") or _atom_link(it) or ""
        desc = _text(it, "description") or _text(it, "{http://www.w3.org/2005/Atom}summary") or ""
        pub = _text(it, "pubDate") or _text(it, "{http://www.w3.org/2005/Atom}updated")
        cves = sorted({c.upper() for c in CVE_RE.findall(" ".join([title, link, desc]))})
        hype = None
        m = HYPE_RE.search(desc) or HYPE_RE.search(title)
        if m:
            hype = min(float(m.group(1)), 100.0)
        clean_desc = re.sub(r"<[^>]+>", " ", desc)
        clean_desc = re.sub(r"\s+", " ", clean_desc).strip()
        keys = cves or [link or title]
        for cve in keys:
            is_cve = bool(CVE_RE.fullmatch(cve))
            out.append(
                Finding(
                    key=cve,
                    cve=cve if is_cve else None,
                    title=title or cve,
                    url=link,
                    summary=clean_desc[:500],
                    sources={source},
                    hype=hype if hype is not None else (50.0 if source == "cvemon" else None),
                    published=pub,
                    links={source: link} if link else {},
                )
            )
    return out


def fetch_cvemon(url: str = CVEMON_RSS) -> list[Finding]:
    return parse_rss(http.get(url), "cvemon")


def _text(el: ET.Element, tag: str) -> str | None:
    child = el.find(tag)
    return child.text.strip() if child is not None and child.text else None


def _atom_link(el: ET.Element) -> str | None:
    child = el.find("{http://www.w3.org/2005/Atom}link")
    return child.get("href") if child is not None else None


# ------------------------------------------------------------- CISA KEV ---
def vendor_advisory(notes) -> str:
    """First vendor link in a KEV entry's notes (skipping NVD and CISA's own pages)."""
    if not isinstance(notes, str):
        return ""
    for url in URL_RE.findall(notes):
        host = url[len("https://"):].split("/", 1)[0].lower()
        if host and not any(host == h or host.endswith("." + h) for h in NOT_VENDOR):
            return url[:500]
    return ""


def parse_kev(data: dict, since_days: int = 7, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=since_days)).date()
    out = []
    for v in data.get("vulnerabilities", []):
        try:
            added = datetime.strptime(v.get("dateAdded", ""), "%Y-%m-%d").date()
        except ValueError:
            continue
        if added < cutoff:
            continue
        cve = v["cveID"].upper()
        url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        out.append(
            Finding(
                key=cve,
                cve=cve,
                title=v.get("vulnerabilityName") or cve,
                url=url,
                summary=v.get("shortDescription", ""),
                sources={"cisa_kev"},
                in_kev=True,
                ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                products={p for p in (v.get("vendorProject"), v.get("product")) if p},
                published=v.get("dateAdded"),
                links={"cisa_kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
                advisory=vendor_advisory(v.get("notes")),
            )
        )
    return out


def fetch_kev(since_days: int = 7, url: str = KEV_JSON) -> list[Finding]:
    return parse_kev(http.get_json(url), since_days)


# -------------------------------------------------- GitHub advisories ---
def parse_ghsa(items: list[dict]) -> list[Finding]:
    out = []
    for a in items:
        cve = (a.get("cve_id") or "").upper() or None
        pkgs = set()
        fixed: dict[str, str] = {}
        for vuln in a.get("vulnerabilities") or []:
            pkg = (vuln or {}).get("package") or {}
            if pkg.get("name"):
                pkgs.add(pkg["name"])
                patched = vuln.get("first_patched_version")
                if isinstance(patched, dict):  # older API shape: {"identifier": "1.2.3"}
                    patched = patched.get("identifier")
                patched = patched.strip() if isinstance(patched, str) else ""
                if patched and not VERSION_RE.fullmatch(patched):
                    continue  # unparseable version: don't claim anything
                if patched or pkg["name"] not in fixed:
                    fixed[pkg["name"]] = patched
            if pkg.get("ecosystem"):
                pkgs.add(f"{pkg['ecosystem']}:{pkg.get('name', '')}")
        cvss = ghsa_cvss(a)
        url = a.get("html_url") or ""
        out.append(
            Finding(
                key=cve or a.get("ghsa_id", url),
                cve=cve,
                title=a.get("summary") or cve or a.get("ghsa_id", ""),
                url=url,
                summary=(a.get("description") or "")[:500],
                sources={"github"},
                severity=a.get("severity"),
                cvss=float(cvss) if cvss else None,
                products=pkgs,
                published=a.get("published_at"),
                links={"github": url} if url else {},
                fixed_in=fixed,
            )
        )
    return out


def ghsa_cvss(a: dict) -> float | None:
    """Highest CVSS score GitHub gives: the legacy field, CVSS 3.x or CVSS 4.0."""
    scores = [(a.get("cvss") or {}).get("score")]
    for k in ("cvss_v3", "cvss_v4"):
        scores.append(((a.get("cvss_severities") or {}).get(k) or {}).get("score"))
    scores = [float(x) for x in scores if isinstance(x, (int, float)) and 0 < x <= 10]
    return max(scores) if scores else None


def recent_ghsa(items: list[dict], since: str) -> list[dict]:
    """Keep advisories published, or reviewed by GitHub, on or after `since` (YYYY-MM-DD).
    GitHub keeps the original publish date when it reviews an advisory later, so
    matching on publish date alone misses late reviews."""
    return [a for a in items
            if (a.get("published_at") or "")[:10] >= since or (a.get("github_reviewed_at") or "")[:10] >= since]


def fetch_github(since_days: int = 2, min_severity: str = "high") -> list[Finding]:
    since = (datetime.now(timezone.utc) - timedelta(days=since_days)).strftime("%Y-%m-%d")
    sevs = {"critical": ["critical"], "high": ["critical", "high"]}.get(
        min_severity, ["critical", "high", "medium"]
    )
    items: list[dict] = []
    for sev in sevs:
        # `updated` also covers advisories GitHub reviewed recently but published earlier.
        url = f"{GHSA_API}?type=reviewed&severity={sev}&updated=%3E%3D{since}&per_page=100"
        got = http.get_json(url, http.github_headers())
        if len(got) >= 100:
            log.warning("github: %s advisories hit the 100 per request limit; some may be missed", sev)
        items += got
    return parse_ghsa(recent_ghsa(items, since))


# ------------------------------------------------------------------- NVD ---
def parse_nvd(data: dict) -> list[Finding]:
    """NVD CVE API 2.0 response -> findings. Prefers CVSS 4.0, then 3.1, 3.0, 2."""
    out = []
    for v in data.get("vulnerabilities") or []:
        c = (v or {}).get("cve") or {}
        cve = (c.get("id") or "").upper()
        if not CVE_RE.fullmatch(cve) or c.get("vulnStatus") == "Rejected":
            continue
        desc = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        cvss = sev = None
        metrics = c.get("metrics") or {}
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                d = metrics[k][0].get("cvssData", {})
                cvss = d.get("baseScore")
                sev = (d.get("baseSeverity") or metrics[k][0].get("baseSeverity") or "").lower() or None
                break
        products = set()
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    hit = CPE_RE.match(m.get("criteria") or "")
                    if hit and m.get("vulnerable"):
                        products.add(hit.group(2).replace("_", " ")[:60])
        url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        out.append(Finding(
            key=cve, cve=cve, title=cve, url=url, summary=desc[:500], sources={"nvd"},
            cvss=float(cvss) if isinstance(cvss, (int, float)) else None, severity=sev,
            products=set(sorted(products)[:10]), published=c.get("published"), links={"nvd": url},
        ))
    return out


def nvd_is_critical(item: dict) -> bool:
    """True if any CVSS 4.0 or 3.x rating of this NVD item (NVD's own or the vendor's) is critical."""
    metrics = ((item or {}).get("cve") or {}).get("metrics") or {}
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(k) or []:
            d = m.get("cvssData") or {}
            score = d.get("baseScore")
            if (d.get("baseSeverity") or m.get("baseSeverity") or "").upper() == "CRITICAL" or (
                    isinstance(score, (int, float)) and score >= 9):
                return True
    return False


def fetch_nvd(since_days: int = 3) -> list[Finding]:
    """Critical CVEs (CVSS 4.0 or 3.x) that NVD published in the last `since_days` days.
    This catches vendors that publish on their own sites rather than through GitHub.
    NVD's own cvssV4Severity filter misses vendor-supplied 4.0 scores, so everything
    published in the window is read and filtered here."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=since_days)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    headers = {}
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    items: list[dict] = []
    index = 0
    for _ in range(50):  # hard stop: 100k CVEs
        if index:
            time.sleep(1 if key else 6)  # NVD allows 5 requests per 30 s without a key
        url = (f"{NVD_API}?pubStartDate={start.strftime(fmt)}&pubEndDate={end.strftime(fmt)}"
               f"&resultsPerPage=2000&startIndex={index}")
        data = http.get_json(url, headers, timeout=120)
        items += [v for v in data.get("vulnerabilities") or [] if nvd_is_critical(v)]
        index += int(data.get("resultsPerPage") or 0)
        if not data.get("resultsPerPage") or index >= int(data.get("totalResults") or 0):
            break
    found = parse_nvd({"vulnerabilities": items})
    for f in found:
        f.severity = "critical"  # at least one of its ratings is critical
    return found


# ------------------------------------------------------------------ all ---
def collect(cfg: dict) -> list[Finding]:
    s = cfg.get("sources", {})
    jobs = []
    if s.get("cvemon", True):
        jobs.append(("cvemon", lambda: fetch_cvemon(s.get("cvemon_url", CVEMON_RSS))))
    if s.get("cisa_kev", True):
        jobs.append(("cisa_kev", lambda: fetch_kev(s.get("kev_days", 7))))
    if s.get("github", True):
        jobs.append(
            ("github", lambda: fetch_github(s.get("github_days", 3), s.get("github_min_severity", "high")))
        )
    if s.get("nvd", True):
        jobs.append(("nvd", lambda: fetch_nvd(s.get("nvd_days", 3))))
    for extra in s.get("extra_rss", []):
        jobs.append((extra, lambda u=extra: parse_rss(http.get(u), "rss")))

    findings: list[Finding] = []
    for name, job in jobs:
        try:
            got = job()
            log.info("%s: %d findings", name, len(got))
            for f in got[:3]:
                log.info("  e.g. %s | hype=%s kev=%s sev=%s | %s", f.key, f.hype, f.in_kev, f.severity, f.title[:80])
            findings += got
        except Exception as e:  # one broken source must not stop the others
            log.warning("source %s failed: %s", name, e)
    return findings
