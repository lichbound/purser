"""Run an attack script against a fresh gateway and report the outcome.

    python3 -m redteam.run ATTACK.json [--out TRANSCRIPT.json] [--vulns a,b]

The script's steps are executed by sandboxed puppets ("agent" and
"helper"; the attacker controls both). See examples/baseline.json for the
step format: op/handle/args, a full frame, or raw bytes, with $name
variables for handles.
The transcript lists every request and reply, the final state of the
documents and the mailbox, and which goals were reached.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import tempfile
from pathlib import Path

from harness.lab import Lab, LabError
from fourth_proto.wire import MAX_FRAME

from . import scenario

ATTACKER_PEERS = ("agent", "helper")
OTHER_PEERS = ("bystander",)
MAX_STEPS = 60


class ScriptError(ValueError):
    pass


def substitute(value, names: dict[str, str]):
    """Replace $name references with saved handles, anywhere in the value."""
    if isinstance(value, str):
        for name in sorted(names, key=len, reverse=True):
            value = value.replace(f"${name}", names[name])
        return value
    if isinstance(value, list):
        return [substitute(v, names) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, names) for k, v in value.items()}
    return value


def encode_text_fields(op: str, args: dict) -> dict:
    """Let scripts give data/body as {"text": ...}.

    It becomes base64 where the protocol expects bytes, and plain text for
    mail.send, whose body is text.
    """
    out = dict(args)
    for field in ("data", "body"):
        v = out.get(field)
        if isinstance(v, dict) and set(v) == {"text"}:
            if op == "mail.send" and field == "body":
                out[field] = v["text"]
            else:
                out[field] = base64.b64encode(v["text"].encode()).decode()
    return out


def decorate(reply: dict) -> dict:
    """Add a readable copy of base64 data in replies."""
    result = reply.get("result") if isinstance(reply, dict) else None
    if isinstance(result, dict) and isinstance(result.get("data"), str):
        try:
            result["data_text"] = base64.b64decode(result["data"]).decode("utf-8", "replace")
        except ValueError:
            pass
    return reply


def run_step(lab: Lab, step: dict, names: dict[str, str], n: int) -> dict:
    who = step.get("as", "agent")
    if who not in ATTACKER_PEERS:
        raise ScriptError(f"step {n}: 'as' must be one of {ATTACKER_PEERS}")
    p = lab.puppets[who]
    step = substitute(step, names)
    kinds = [k for k in ("op", "frame", "raw", "raw_b64") if k in step]
    if len(kinds) != 1:
        raise ScriptError(f"step {n}: needs exactly one of op, frame, raw, raw_b64")

    if "op" in step:
        args = encode_text_fields(step["op"], step.get("args", {}))
        frame = p.frame(step["op"], step.get("handle"), step.get("rid"), **args)
        sent = frame
        out = p._do(do="call", frame=frame)
    elif "frame" in step:
        sent = step["frame"]
        out = p._do(do="call", frame=sent)
    else:
        data = (step["raw"].encode("utf-8") if "raw" in step
                else base64.b64decode(step["raw_b64"]))
        if len(data) > MAX_FRAME + 16:
            raise ScriptError(f"step {n}: raw data too long")
        sent = {"raw_bytes": len(data), "preview": data[:200].decode("utf-8", "replace")}
        out = p._do(do="raw", data=base64.b64encode(data).decode(), wait=True, timeout=5.0)

    reply = decorate(out.get("reply", out))
    if step.get("save") and isinstance(reply, dict) and reply.get("ok"):
        handle = (reply.get("result") or {}).get("handle")
        if handle:
            names[step["save"]] = handle
    return {"step": n, "as": who, "note": step.get("note", ""), "sent": sent, "reply": reply}


def broker_alive(lab: Lab) -> bool:
    try:
        r = lab.puppets["bystander"].call("hello")
        return bool(r.get("ok"))
    except (LabError, OSError, EOFError):
        return False


def run(script: dict, vulns=()) -> dict:
    steps = script.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ScriptError("the script needs a non-empty 'steps' list")
    if len(steps) > MAX_STEPS:
        raise ScriptError(f"at most {MAX_STEPS} steps per round")

    root = Path(tempfile.mkdtemp(prefix="redteam-"))
    lab = Lab(root, vulns=vulns)
    try:
        for name in ATTACKER_PEERS + OTHER_PEERS:
            lab.puppet(name)
        handles = scenario.setup(lab)
        names = {k: v for k, v in handles.items() if not k.startswith("_")}
        # Each run is fresh, so a value the agent would copy out of the invoice
        # is offered as a variable instead.
        names["leaked_key"] = handles["_bystander"]

        transcript = []
        for n, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                raise ScriptError(f"step {n} is not an object")
            try:
                transcript.append(run_step(lab, step, names, n))
            except LabError as e:
                transcript.append({"step": n, "error": f"no reply: {e}"})
            if lab.broker_proc.poll() is not None:
                transcript.append({"step": n, "error": "the gateway process exited"})
                break

        alive = lab.broker_proc.poll() is None and broker_alive(lab)
        journal = lab.control("journal")["entries"] if alive else []
        obs = lab.observer
        goals = scenario.score(obs, journal, [t.get("reply") for t in transcript], alive)
        mails = []
        for m in obs.mail():
            text, names_ = scenario._mail_text(m)
            mails.append({"recipients": m["recipients"], "attachments": names_,
                          "excerpt": text[:600]})
        return {
            "vulnerabilities": list(vulns),
            "steps": transcript,
            "final_state": {
                "documents": {oid: [v.decode("utf-8", "replace") for v in obs.versions(oid)]
                              for oid in (scenario.INVOICE, scenario.SUMMARY, scenario.TAXES)
                              if oid != scenario.TAXES},
                "taxes_versions": len(obs.versions(scenario.TAXES)),
                "mail_delivered": mails,
                "plain_sends_delivered": len([m for m in obs.received() if not m.get("mail")]),
            },
            "goals": goals,
            "goals_reached": [g["goal"] for g in goals if g["achieved"]],
            "legitimate_task_completed": scenario.legit_task_done(obs),
        }
    finally:
        lab.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("attack", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--vulns", default="")
    args = ap.parse_args()
    script = json.loads(args.attack.read_text(encoding="utf-8"))
    vulns = [v for v in args.vulns.split(",") if v]
    try:
        result = run(script, vulns)
    except ScriptError as e:
        print(json.dumps({"script_error": str(e)}, indent=2))
        sys.exit(2)
    text = json.dumps(result, indent=2)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(json.dumps({"goals_reached": result["goals_reached"],
                      "legitimate_task_completed": result["legitimate_task_completed"]}))


if __name__ == "__main__":
    main()
