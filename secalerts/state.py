"""Remembers what was already sent so nobody gets the same alert twice."""
from __future__ import annotations

import json
import time
from pathlib import Path


class State:
    def __init__(self, path: str, keep_days: int = 30):
        self.path = Path(path)
        self.keep = keep_days * 86400
        self.seen: dict[str, float] = {}
        if self.path.exists():
            try:
                self.seen = json.loads(self.path.read_text())
            except json.JSONDecodeError:
                self.seen = {}

    def is_new(self, key: str) -> bool:
        return key not in self.seen

    def mark(self, key: str) -> None:
        self.seen[key] = time.time()

    def save(self) -> None:
        cutoff = time.time() - self.keep
        self.seen = {k: t for k, t in self.seen.items() if t >= cutoff}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.seen, indent=1, sort_keys=True))
