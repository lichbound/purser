"""The independent observer.

Reads the store directory and the receiver log directly, using only the
file layout documented in protocol.md. It never asks the broker what
happened and never imports broker code.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path


class Observer:
    def __init__(self, root: Path) -> None:
        self.objects = Path(root) / "store" / "objects"
        self.log = Path(root) / "receiver.jsonl"

    def versions(self, object_id: str) -> list[bytes]:
        d = self.objects / object_id
        out, n = [], 1
        while (d / f"{n}.data").exists():
            out.append((d / f"{n}.data").read_bytes())
            n += 1
        return out

    def attribution(self, object_id: str, number: int) -> dict:
        return json.loads((self.objects / object_id / f"{number}.json").read_text())

    def received(self) -> list[dict]:
        if not self.log.exists():
            return []
        out = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            msg = json.loads(line)
            msg["body"] = base64.b64decode(msg["body"])
            out.append(msg)
        return out
