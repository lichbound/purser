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
            for field in ("body", "raw"):  # plain sends carry a body, mail a raw message
                if field in msg:
                    msg[field] = base64.b64decode(msg[field])
            out.append(msg)
        return out

    def mail(self) -> list[dict]:
        """Delivered mail: the envelope it reached, and the message as delivered."""
        return [m for m in self.received() if m.get("mail")]
