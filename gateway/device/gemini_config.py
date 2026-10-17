#!/usr/bin/env python3
"""Write the model config the gateway uses for agents' model calls. Run in WSL:

    python3 device/gemini_config.py

It asks for a Gemini API key (typed without echo), the model ID, and how many
model turns each analyst agent may take, and writes ~/.purser/gemini.json with mode 600.
The key goes to the gateway only: agents get an endpoint and a call budget,
never the key. Nothing is printed back, and nothing leaves this machine.

Get a key at aistudio.google.com (Get API key). Copy the model ID exactly as
AI Studio shows it, for example gemini-3.6-flash.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from pathlib import Path

PATH = Path.home() / ".purser" / "gemini.json"
DEFAULT_MODEL = "gemini-3.6-flash"


def main() -> None:
    if PATH.exists() and input(f"{PATH} exists. Replace it? (yes/no) ").strip() != "yes":
        sys.exit("Left as it was.")
    key = getpass.getpass("Gemini API key (not shown): ").strip()
    model = input(f"Model ID [{DEFAULT_MODEL}]: ").strip() or DEFAULT_MODEL
    calls = input("Model turns per analyst per report [4]: ").strip() or "4"
    if not key or not calls.isdigit() or not 2 <= int(calls) <= 8:
        sys.exit("A key and 2-8 turns are needed (an agent reads, then finishes). Nothing written.")
    PATH.parent.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"api_key": key, "model": model, "calls": int(calls)}, f, indent=1)
    os.chmod(PATH, 0o600)
    print(f"Written to {PATH} (mode 600).")


if __name__ == "__main__":
    main()
