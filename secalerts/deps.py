"""Build a watchlist from dependency files (go.mod, requirements.txt, package.json).

Findings that touch one of your dependencies are highlighted (and can be the only
ones sent, with mode = "watchlist").

Matching rules, to stay useful without false alarms:
- exact package match against advisory package names, e.g. "go:github.com/gin-gonic/gin"
  or "npm:express" (GitHub advisories list affected packages);
- otherwise a whole-word match of the package's short name ("gin", "express", "django")
  in the title and product names, skipping names that are too short or too
  generic to mean anything ("core", "utils", "v2", ...).
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from . import http
from .models import Finding

log = logging.getLogger(__name__)

GENERIC = {
    "api", "app", "cli", "client", "common", "config", "core", "crypto", "errors", "http", "json",
    "lib", "log", "logger", "logging", "net", "server", "sdk", "sync", "sys", "test", "testing",
    "text", "time", "tools", "types", "util", "utils", "uuid", "yaml", "base", "auth", "build",
    "cache", "data", "debug", "docs", "image", "init", "io", "main", "mock", "node", "parser",
    "path", "react-dom", "request", "requests", "router", "runtime", "schema", "semver", "shared", "store",
    "stream", "template", "toml", "url", "web",
}
MIN_WORD = 4


@dataclass(frozen=True)
class Dep:
    ecosystem: str  # "go", "npm" or "pip" (GitHub advisory ecosystem names)
    name: str       # full package name / module path
    source: str     # file it came from, for the alert text

    @property
    def short(self) -> str:
        """The name people write in titles: last useful path segment."""
        parts = [p for p in self.name.lower().split("/") if p and not re.fullmatch(r"v\d+", p)]
        return parts[-1] if parts else self.name.lower()

    @property
    def text_term(self) -> str | None:
        s = self.short
        if len(s) < MIN_WORD or s in GENERIC:
            return None
        return s


# ---------------------------------------------------------------- parse ---
def parse_go_mod(text: str, source: str = "go.mod") -> list[Dep]:
    deps, in_block = [], False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        mod = line.split()[0]
        if "." in mod.split("/")[0]:  # real module paths start with a domain
            deps.append(Dep("go", mod, source))
    return deps


def parse_requirements(text: str, source: str = "requirements.txt") -> list[Dep]:
    deps = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m:
            deps.append(Dep("pip", m.group(1).lower().replace("_", "-"), source))
    return deps


def parse_package_json(text: str, source: str = "package.json") -> list[Dep]:
    data = json.loads(text)
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        names |= set((data.get(key) or {}).keys())
    return [Dep("npm", n, source) for n in sorted(names)]


PARSERS = {"go.mod": parse_go_mod, "package.json": parse_package_json}


def parse_file(name: str, text: str) -> list[Dep]:
    base = name.rsplit("/", 1)[-1].split("?", 1)[0]
    if base in PARSERS:
        return PARSERS[base](text, base)
    if base.endswith(".txt") or base.endswith(".in"):
        return parse_requirements(text, base)
    raise ValueError(f"unknown dependency file type: {base} (use go.mod, package.json or requirements*.txt)")


def load(paths: list[str]) -> list[Dep]:
    """Read local paths or https URLs. A broken file is logged and skipped."""
    deps: list[Dep] = []
    for p in paths:
        try:
            if p.startswith("https://"):
                text = http.get(p).decode("utf-8", "replace")
            elif p.startswith("http://"):
                raise ValueError("only https URLs are allowed")
            else:
                text = Path(p).read_text(encoding="utf-8")
            got = parse_file(p, text)
            log.info("watch file %s: %d dependencies", p, len(got))
            deps += got
        except Exception as e:
            log.warning("watch file %s skipped: %s", p, e)
    return deps


# ---------------------------------------------------------------- match ---
class Watch:
    def __init__(self, deps: list[Dep], terms: list[str] | None = None):
        self.terms = [t.lower() for t in (terms or []) if t]
        self.exact: dict[str, Dep] = {}
        self.words: dict[str, Dep] = {}
        for d in deps:
            self.exact[f"{d.ecosystem}:{d.name}".lower()] = d
            if d.text_term:
                self.words.setdefault(d.text_term, d)
        self._re = (re.compile(r"(?<![\w.-])(" + "|".join(map(re.escape, sorted(self.words, key=len, reverse=True)))
                               + r")(?![\w-])", re.I) if self.words else None)

    def __bool__(self) -> bool:
        return bool(self.terms or self.exact)

    def hits(self, f: Finding) -> list[str]:
        """Names of your dependencies (or watchlist terms) this finding mentions."""
        found: dict[str, None] = {}
        products = {p.lower() for p in f.products}
        for p in products:
            if p in self.exact:
                found[self.exact[p].name] = None
        if self._re:  # short names: title and product names only, summaries are too wordy
            for m in self._re.finditer(" ".join([f.title, *f.products])):
                found[self.words[m.group(1).lower()].name] = None
        low = " ".join([f.title, f.summary, *f.products]).lower()
        for t in self.terms:
            if t in low:
                found[t] = None
        return list(found)


def from_config(cfg: dict) -> Watch:
    fcfg = cfg.get("filter", {})
    return Watch(load(fcfg.get("watch_files", [])), fcfg.get("watchlist", []))
