"""The Mac side of the demo: pair, open the approvals page, run the remote worker.

Started by start.sh with the kit folder (iCloud Drive/Documents/Purser/kit).
It copies the code out of iCloud, waits for the PC's pairing details, pairs
(you create the passkey with Touch ID), opens the approvals page, then waits
for the worker bundle, moves it out of iCloud, and starts the worker.
"""

from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

FRESH = 600  # seconds: older pairing details are from an earlier run


def open_device(helper, pairing, pem):
    """Reuse this device's pairing on a standing service, or pair once."""
    if pairing.get("mode") == "existing":
        if not helper.STATE.exists():
            raise RuntimeError("This Mac has no paired device. Open pairing explicitly from the operator CLI.")
        saved = json.loads(helper.STATE.read_text())
        if saved.get("gateway") != pairing["gateway"] or saved.get("peer") != pairing["person"]:
            raise RuntimeError("This Mac's person identity belongs to another gateway/person; not replacing it.")
        if saved.get("certificate") != pem:
            raise RuntimeError("This Mac's saved service certificate differs; no worker started.")
        device = helper.Device(saved)
        device.serve()
        return device
    device = helper.Device({"person": pairing["person"]})
    device.serve()
    webbrowser.open(helper.ORIGIN)
    state = device.pair(pairing["gateway"], pairing["code"], pem, pairing["person"])
    helper.save(state)
    return device


def say(line: str) -> None:
    print(line, flush=True)


def wait_for(path: Path, what: str, check=lambda data: True) -> dict:
    from bosun.state_json import document, NewerState
    say(f"Waiting for {what} ({path.name} in iCloud Drive)...")
    while True:
        if path.exists():
            try:
                data = document(json.loads(path.read_text()), path.name)
                if check(data):
                    return data
            except NewerState:
                raise
            except (ValueError, OSError):
                pass  # still syncing
        time.sleep(1)


def main() -> None:
    if not ssl.HAS_TLSv1_3:
        sys.exit(f"This Python ({ssl.OPENSSL_VERSION}) can't do TLS 1.3. Use Homebrew's python3.")
    kit = Path(sys.argv[1])
    share = kit.parent
    home = Path.home() / ".purser-kit"
    code = home / "code"
    if code.exists():
        shutil.rmtree(code)
    shutil.copytree(kit, code)  # run from a local copy, not the synced folder
    sys.path.insert(0, str(code))
    import purser_person

    pairing = wait_for(share / "pairing.json", "the PC to start",
                       lambda d: time.time() - d.get("created", 0) < FRESH)
    try:
        pem, seen = purser_person.fetch_certificate(pairing["gateway"])
    except OSError:
        sys.exit("Cannot reach Purser from this Mac. Start the Windows 8753 forwarder and check the LAN address; no worker started.")
    if seen != pairing["fingerprint"]:
        sys.exit("The gateway's certificate doesn't match the one the PC published. Not pairing.")
    say(f"Gateway {pairing['gateway']} verified. Create your passkey with Touch ID in the browser.")
    device = open_device(purser_person, pairing, pem)
    say(f"Paired as {device.state['peer']}. The approvals page is open: leave it there.")
    webbrowser.open(purser_person.ORIGIN)

    run = pairing["run"]
    bundle = wait_for(share / "bundle.json", "the worker's bundle",
                      lambda d: d.get("peer", "").startswith(run + "_"))
    local = home / "bundle.json"
    fd = os.open(local, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(bundle, f)
    (share / "bundle.json").unlink(missing_ok=True)  # one-time secret: out of iCloud now
    state_dir = Path.home() / ".bosun" / bundle["peer"]
    worker = subprocess.Popen([sys.executable, "-m", "bosun.worker", "--remote", "--bundle", str(local),
                               "--state", str(state_dir)], cwd=code)
    say("Worker started. When the report is ready, approve it on the approvals page "
        "with Touch ID. Ctrl-C here when you're done.")
    try:
        worker.wait()
    except KeyboardInterrupt:
        worker.terminate()
        worker.wait()
        say("Stopped.")


if __name__ == "__main__":
    main()
