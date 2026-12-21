"""CLI: python -m secalerts [--config config.toml] [--dry-run]"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import engine, http, site, slack, sources
from .state import State


def load_config(path: str | None) -> dict:
    if path and Path(path).exists():
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    return {}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secalerts", description="Send viral security findings to Slack")
    p.add_argument("--config", default=os.environ.get("SECALERTS_CONFIG", "config.toml"))
    p.add_argument("--dry-run", action="store_true", help="print findings, don't send or save state")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.add_argument("--site", metavar="DIR", help="also write a static web page of recent findings to DIR")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = load_config(args.config)
    webhook = os.environ.get("SLACK_WEBHOOK_URL") or cfg.get("slack", {}).get("webhook_url")
    state = State(os.environ.get("SECALERTS_STATE", cfg.get("state_file", "state/seen.json")))

    # Rank everything first, then cap only the *new* findings, so findings already
    # sent can't use up the per-run slots and push new ones out.
    limit = cfg.get("filter", {}).get("max_per_run", 15)
    uncapped = {**cfg, "filter": {**cfg.get("filter", {}), "max_per_run": 10_000}}
    selected = engine.select(sources.collect(cfg), uncapped)
    picked = [f for f in selected if state.is_new(f.key)][:limit]
    for f in picked:
        logging.info("  %5.1f %s %s", f.score, f.cve or f.key, f.title[:80])
    logging.info("%d new findings to send", len(picked))

    if args.json:
        print(json.dumps([{**f.__dict__, "sources": sorted(f.sources), "products": sorted(f.products)}
                          for f in picked], indent=2, default=str))
    elif args.dry_run or not webhook:
        for f in picked:
            print(f"[{f.score:5.1f}] {f.cve or f.key}  {f.title[:90]}  ({', '.join(sorted(f.sources))})")

    if args.site:
        history = Path(state.path).parent / "history.json"
        now = datetime.now(timezone.utc)
        if args.dry_run:
            records = [site.to_record(f, now.strftime(site.STAMP)) for f in selected]
        else:
            seed = None
            site_url = os.environ.get("SECALERTS_SITE_URL", "")
            if not history.exists() and site_url.startswith("https://"):
                # Archive lost (e.g. Actions cache evicted): rebuild it from the published page.
                try:
                    seed = site.load_records(http.get_json(site_url.rstrip("/") + "/findings.json"))
                    logging.info("Restored %d archived findings from %s", len(seed), site_url)
                except Exception as e:
                    logging.warning("Could not restore archive from %s: %s", site_url, e)
            keep = int(cfg.get("site", {}).get("keep_days", site.KEEP_DAYS))
            records = site.update_history(history, selected, now, seed=seed, keep_days=keep)
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        site.write_site(args.site, records, now, repo_url=f"https://github.com/{repo}" if repo else "")
        logging.info("Wrote web page with %d findings to %s", len(records), args.site)

    if args.dry_run:
        return 0
    if not webhook:
        logging.warning("No SLACK_WEBHOOK_URL set; printed findings instead of sending")
        return 0
    if picked:
        slack.send(webhook, picked)
    for f in picked:
        state.mark(f.key)
    state.save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
