"""One line per event, written as it happens, so a timeout keeps what was seen."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

_MAX_REQUESTS = 5000


class Events:
    def __init__(self, job_dir: Path) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        self._file = os.fdopen(os.open(job_dir / "events.jsonl", flags, 0o640), "w")
        self._seen: set[str] = set()
        self.routes: Counter[str] = Counter()  # per identity

    def request(self, **event: object) -> None:
        key = json.dumps([event.get(k) for k in ("identity", "method", "path", "query_names", "held")])
        if key in self._seen or len(self._seen) >= _MAX_REQUESTS:
            return
        self._seen.add(key)
        self.routes[str(event["identity"])] += 1
        self._write({"kind": "request", **event})

    def observation(self, **event: object) -> None:
        self._write({"kind": "xss", **event})

    def done(self, **summary: object) -> None:
        self._write({"kind": "done", **summary})
        self._file.close()

    def _write(self, event: dict[str, object]) -> None:
        self._file.write(json.dumps(event) + "\n")
        self._file.flush()
