"""Explicit lab profile for Bosun's unchanged service-launching test fixture.

Load only with pytest -p bosun_file_profile --basetemp=<disposable directory>.
No production environment-variable bypass: write service.json on test state only.
"""
import json
from pathlib import Path
import subprocess


def pytest_configure(config):
    if not config.option.basetemp:
        raise RuntimeError("bosun_file_profile requires an explicit disposable --basetemp")
    base = Path(config.option.basetemp).resolve()
    original = subprocess.Popen

    def launch(args, *positional, **kwargs):
        if (isinstance(args, (list, tuple)) and "purser.service" in args and "--state" in args):
            state = Path(args[args.index("--state") + 1]).resolve()
            if not state.is_relative_to(base):
                raise RuntimeError("test service state must stay under --basetemp")
            state.mkdir(parents=True, exist_ok=True)
            path = state / "service.json"
            values = json.loads(path.read_text()) if path.exists() else {}
            values.setdefault("locker", "file")
            path.write_text(json.dumps(values))
            path.chmod(0o600)
        return original(args, *positional, **kwargs)

    subprocess.Popen = launch
