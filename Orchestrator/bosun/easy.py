"""The PC side of the all-together demo, in one command. Run in WSL from Orchestrator/:

    python3 -m bosun.easy

It starts the Windows forwarders (unless they're already running), the
lab with your real person, real mail, and the model, and the coordinator.
Files for the Mac go through iCloud Drive (Documents/Purser):

    kit/           the Mac's code and its start script (refreshed every run)
    pairing.json   the gateway address, pairing code, and certificate fingerprint
    bundle.json    the remote worker's one-time bundle

pairing.json and bundle.json are single-use and expire within minutes; this
script deletes them when it's done, and the Mac deletes each once read. On
the Mac, run:  sh ~/Documents/Purser/kit/start.sh
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import time
from pathlib import Path

from .lab import DemoLab
from .remote_demo import coordinate

ORCH = Path(__file__).resolve().parents[1]
GATEWAY = ORCH.parent / "gateway"
SHARE = Path("/mnt/c/Users/mryan/iCloudDrive/Documents/Purser")


def say(line: str) -> None:
    print(line, flush=True)


def powershell(command: str) -> str:
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command", command],
                          capture_output=True, text=True, timeout=30).stdout.strip()


def lan_ip() -> str:
    found = powershell("(Get-NetIPAddress -AddressFamily IPv4 -PrefixOrigin Dhcp,Manual "
                       "-ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch "
                       "'vEthernet|Loopback' -and $_.IPAddress -notlike '169.254.*' }).IPAddress")
    addresses = found.split()
    if not addresses:
        raise SystemExit("Couldn't find this PC's network address; pass --public-host.")
    return addresses[0]


def forwarders() -> list[subprocess.Popen]:
    """The two Windows forwarders, unless something already listens on their ports."""
    script = subprocess.run(["wslpath", "-w", str(ORCH / "forward.ps1")], capture_output=True,
                            text=True).stdout.strip()
    started = []
    for listen, target in ((8743, 8742), (8745, 8744)):
        if powershell(f"Get-NetTCPConnection -State Listen -LocalPort {listen} -ErrorAction SilentlyContinue"):
            say(f"Port {listen} already has a listener on Windows; using it.")
            continue
        started.append(subprocess.Popen(
            ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File", script,
             "-ListenPort", str(listen), "-TargetPort", str(target)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL))
        say(f"Forwarding Windows port {listen} to {target}.")
    return started


def publish_kit(share: Path) -> None:
    kit = share / "kit"
    if kit.exists():
        shutil.rmtree(kit)
    (kit / "bosun").mkdir(parents=True)
    for f in (ORCH / "bosun").glob("*.py"):
        shutil.copy(f, kit / "bosun" / f.name)
    shutil.copy(GATEWAY / "device" / "purser_person.py", kit / "purser_person.py")
    for f in ("mac_easy.py", "start.sh"):
        shutil.copy(ORCH / "mac" / f, kit / f)


def main() -> int:
    home = Path.home() / ".purser"
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--share", type=Path, default=SHARE, help="a folder the Mac also sees")
    ap.add_argument("--public-host", help="this PC's address on the network (found if omitted)")
    ap.add_argument("--person", default="matt")
    ap.add_argument("--service", type=Path, help="join a standing service; never start/stop it")
    ap.add_argument("--service-directory", type=Path, default=Path.home() / ".bosun" / "service")
    ap.add_argument("--recipient", help="inbox for a new service setup (otherwise prompted)")
    ap.add_argument("--input-a", type=Path)
    ap.add_argument("--input-b", type=Path)
    ap.add_argument("--model-endpoint", default="", help="service already holds this POST endpoint's credential")
    ap.add_argument("--unconfined", action="store_true",
                    help="UNSAFE: local workers may access host files and network (no confinement)")
    ap.add_argument("--smtp-config", type=Path, default=home / "icloud.json")
    ap.add_argument("--model-config", type=Path, default=home / "gemini.json")
    # For rehearsing without Windows: the ports the Mac dials, and no forwarders.
    ap.add_argument("--gateway-public-port", type=int, default=8743, help=argparse.SUPPRESS)
    ap.add_argument("--channel-public-port", type=int, default=8745, help=argparse.SUPPRESS)
    ap.add_argument("--no-forwarders", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.service:
        if args.gateway_public_port == 8743:
            args.gateway_public_port = 8753
        from .service_easy import run
        return run(args)
    model = args.model_config if args.model_config.exists() else None

    stamp = time.strftime("%m%d-%H%M%S")
    run, base = f"easy-{stamp}", Path("/tmp/purser-easy") / stamp
    share = args.share
    share.mkdir(parents=True, exist_ok=True)
    for stale in ("pairing.json", "bundle.json"):
        (share / stale).unlink(missing_ok=True)
    publish_kit(share)
    host = args.public_host or lan_ip()
    say(f"This PC: {host}. Mac files: iCloud Drive/Documents/Purser.")
    started = [] if args.no_forwarders else forwarders()

    def on_pairing(code: str, fingerprint: str) -> None:
        (share / "pairing.json").write_text(json.dumps({
            "gateway": f"{host}:{args.gateway_public_port}", "code": code, "fingerprint": fingerprint,
            "person": args.person, "run": run, "created": time.time()}))
        say("Pairing details are in iCloud Drive. On the Mac: sh ~/Documents/Purser/kit/start.sh")

    lab = None
    try:
        lab = DemoLab(base / "lab", GATEWAY, 8742, smtp_config=args.smtp_config,
                      person=args.person, model_config=model, on_pairing=on_pairing,
                      announce=lambda line: None if line.startswith("On the Mac:") else say(line))
        (share / "pairing.json").unlink(missing_ok=True)
        options = argparse.Namespace(
            config=lab.config_path, directory=base / "bosun", worker_directory=None,
            public_host=host, gateway_public_port=args.gateway_public_port,
            channel_public_port=args.channel_public_port, port=8744,
            timeout=None, run=run, bundle_copy=share / "bundle.json", unconfined=args.unconfined)
        result = coordinate(options)
        # Operator tooling owns the lab/control socket. coordinate() never gets it.
        # A failed lookup is reported, never fatal: the run's own result stands.
        try:
            inspection = lab.reconcile_mail(base / "bosun" / "controller" / "run.sqlite", run)
            say(json.dumps({"Mail evidence after operator lookup": inspection["effects"]}))
        except Exception as exc:  # noqa: BLE001  (an IMAP timeout, a closed gateway, ...)
            say(f"The mail evidence lookup failed ({type(exc).__name__}: {exc}); "
                "the send's status is unchanged.")
        say("Done: check your inbox." if result == 0 else "The run didn't complete; see above.")
        return result
    finally:
        for stale in ("pairing.json", "bundle.json"):
            (share / stale).unlink(missing_ok=True)
        if lab:
            lab.close()
        for proc in started:
            proc.terminate()


if __name__ == "__main__":
    raise SystemExit(main())
