from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """One security finding, possibly merged from several sources."""

    key: str  # CVE id when known, else a source-specific id (e.g. GHSA id)
    title: str
    url: str
    cve: str | None = None
    summary: str = ""
    sources: set[str] = field(default_factory=set)
    hype: float | None = None  # 0-100 social-media hype (cvemon)
    in_kev: bool = False  # CISA Known Exploited Vulnerabilities
    ransomware: bool = False  # KEV says used in ransomware campaigns
    severity: str | None = None  # critical / high / medium / low
    cvss: float | None = None
    products: set[str] = field(default_factory=set)  # vendor, product, package names
    published: str | None = None
    links: dict[str, str] = field(default_factory=dict)  # source name -> url
    score: float = 0.0
    watch_hits: list[str] = field(default_factory=list)  # your dependencies it mentions
    fixed_in: dict[str, str] = field(default_factory=dict)  # package -> first patched version ("" = no fix yet)
    advisory: str = ""  # vendor advisory URL (from CISA KEV notes) when there is no package fix

    def merge(self, other: "Finding") -> None:
        self.sources |= other.sources
        self.products |= other.products
        self.links.update(other.links)
        for pkg, ver in other.fixed_in.items():
            if ver or pkg not in self.fixed_in:
                self.fixed_in[pkg] = ver
        self.advisory = self.advisory or other.advisory
        self.in_kev = self.in_kev or other.in_kev
        self.ransomware = self.ransomware or other.ransomware
        if other.hype is not None:
            self.hype = max(self.hype or 0, other.hype)
        if other.cvss is not None:
            self.cvss = max(self.cvss or 0, other.cvss)
        if _sev_rank(other.severity) > _sev_rank(self.severity):
            self.severity = other.severity
        if len(other.summary) > len(self.summary):
            self.summary = other.summary
        if self.title == self.key and other.title != other.key:
            self.title = other.title
        self.cve = self.cve or other.cve
        self.published = self.published or other.published


_SEV = {"low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}


def _sev_rank(sev: str | None) -> int:
    return _SEV.get((sev or "").lower(), 0)
