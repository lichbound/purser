"""Real TPM proof using a synthetic key, without accessing live Purser state."""
import base64
import json
import secrets
import subprocess
import sys
from build import build

def run():
    helper = build()
    name = "Purser.Locker.Test." + secrets.token_hex(16)
    def call(op, data=None):
        request = {"op": op, "key": name}
        if data is not None:
            request["data"] = base64.b64encode(data).decode("ascii")
        windows = subprocess.check_output(["wslpath", "-w", str(helper)], text=True).strip()
        completed = subprocess.run(["/mnt/c/Windows/System32/cmd.exe", "/d", "/c", windows], input=json.dumps(request), capture_output=True,
                                   text=True, timeout=30)
        try:
            result = json.loads(completed.stdout.lstrip("\ufeff"))
        except ValueError:
            raise RuntimeError(f"helper exit {completed.returncode}: {completed.stderr[:1200]}") from None
        if completed.returncode or not result.get("ok"):
            raise RuntimeError("TPM helper failed: " + result.get("error", "unknown"))
        return result
    metadata = call("create")
    raw = secrets.token_bytes(32)
    wrapped = base64.b64decode(call("wrap", raw)["data"], validate=True)
    restored = base64.b64decode(call("unwrap", wrapped)["data"], validate=True)
    passed = secrets.compare_digest(raw, restored)
    return {"passed": passed, "key": name, "metadata": metadata, "wrapped_bytes": len(wrapped)}

if __name__ == "__main__":
    result = run()
    print(json.dumps(result))
    sys.exit(0 if result["passed"] else 1)
