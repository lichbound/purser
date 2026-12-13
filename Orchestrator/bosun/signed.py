"""Signed setup and renewal (D34, slice 10): the coordinator's authority, asked for and approved by its person.

Interim setup (`service_setup`) has the operator issue a root. Under person-signed
roots (D28-C2) that is refused, so here:

1. The person admits the coordinator with a **zero-operation invitation** made on
   their own enrolled device (`purser_person.py invite-client`). The operator CLI
   adds the documents, owned by that person (D31). Nothing else.
2. The coordinator enrolls with its own key, then **requests its exact scope**:
   the report's documents, its recipients, its model if any (a typed
   `gemini.generate` call, slice 11), a budget, and a lifetime of at most seven days. Nothing exists until the person
   approves, on their phone or helper.
3. It **adopts** the approved grant only if the gateway's status names this
   coordinator, this person and exactly the scope it asked for, and the grant
   is active. Then `coordinator.json` is written, as interim setup writes it.

**Renewal** asks again, with exactly the same scope, once fewer than 24 hours are
left. **Changing the model** (W12(a), D35-C7, slice 13: `python3 -m bosun.signed model NEW
--config coordinator.json`) saves a scope naming the new model and makes a renewal due now;
the coordinator's configuration takes the new model only when the person approves that
renewal, and no new report starts until then. The person's envelope must allow the new
model's endpoint first (`purser-admin envelope change`, gateway step 61). It only happens between runs, never under an unfinished one. An unapproved
renewal leaves the scheduler waiting and saying why; it never falls back to
anything wider, and a lost reply is retried with the same operation ID.

Bosun stays an ordinary client: no Purser import, only the wire protocol and the
operator CLI for documents.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
from dataclasses import asdict
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from .channel import read_bundle, secret_file
from .client import PurserError, ReplyLost, WireClient, canonical, encode
from .service_run import configuration, connect
from .service_setup import MAX_LIFETIME, Admin
from .workflow import Report, check_model_operation, operation_entry

GEMINI_ORIGIN = "https://generativelanguage.googleapis.com"
MAX_OUTPUT_TOKENS = 8192  # Gemini 2.5 counts thinking toward the cap: much less returns nothing
VULNERABILITIES = frozenset({
    "adopt_unchecked",  # adopt whatever the status names, without matching person, requester and scope
    "renew_while_running",  # swap the coordinator's root under an unfinished run
    "renew_new_idem",  # a retry after a lost reply asks again under a fresh operation ID
    "invitation_pin_unchecked",  # enroll with an invitation whose pin differs from the service's
    "model_change_early",  # the configuration takes a new model before the person approves the renewal
})
RENEW_BEFORE = 24 * 3600.0  # ask for a fresh root once fewer than this many seconds are left
POLL_SECONDS = 2.0


class Waiting(Exception):
    """The person hasn't approved yet; nothing was adopted."""


# ---- changing the model (W12(a), D35-C7, slice 13) ----

def change_model(config_path, model, *, vulnerabilities=()) -> dict:
    """Save a scope naming another model and make a renewal due now; the person approves it.

    The configuration keeps the old model until that renewal is approved (`ensure_authority`),
    so no report runs under a root that doesn't name the model it calls. Refused while a
    renewal is already asked for: its operation ID belongs to the scope it asked for.
    """
    _check(vulnerabilities)
    config_path = Path(config_path)
    authority_path = config_path.parent / "authority.json"
    if not authority_path.exists():
        raise ValueError("not a signed coordinator: an interim root's model is the operator's to change")
    authority, config = read_bundle(authority_path), configuration(config_path)
    current = config.get("model_operation")
    if not current:
        raise ValueError("this coordinator has no typed model to change")
    scope = authority["scope"]
    renewal = authority.get("renewal") or {"attempt": 1}
    if "idem" in renewal or "request" in renewal:
        raise ValueError("a renewal is already asked for: approve or decline it on the phone, "
                         "let the scheduler see the answer, then change the model")
    if scope.get("operations") != [operation_entry(current)]:
        raise ValueError("the saved scope doesn't name the configured model (a change may already be "
                         "waiting for the person's approval); inspect authority.json first")
    if model == current["model"]:
        raise ValueError(f"the coordinator already uses {model}")
    wanted = {**current, "model": model}
    check_model_operation(wanted)
    authority["scope"] = {**scope, "operations": [operation_entry(wanted)]}
    authority["renewal"] = renewal
    secret_file(authority_path, authority)
    if "model_change_early" in vulnerabilities:
        config["model_operation"] = wanted
        secret_file(config_path, config)
    endpoints = {}
    if wanted["op"] == "gemini.generate":
        endpoints = {k: f"POST {current['origin']}/v1beta/models/{m}:generateContent"
                     for k, m in (("old", current["model"]), ("new", model))}
    return {"person": authority["person"], "from": current["model"], "to": model, "endpoints": endpoints}


def take_model(config, scope) -> None:
    """After an approved renewal: the configuration's model follows the scope the person approved."""
    current = config.get("model_operation")
    entries = scope.get("operations") or []
    if not current or len(entries) != 1:
        return
    (entry,) = entries
    if (entry["op"], entry["origin"]) != (current["op"], current["origin"]) or len(entry["limits"]["models"]) != 1:
        raise ValueError("the approved scope names another operation than the configured model")
    config["model_operation"] = {**current, "model": entry["limits"]["models"][0],
                                 "max_output_tokens": entry["limits"]["max_output_tokens"]}


def model_main(argv) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m bosun.signed model",
                                     description="Move a signed coordinator's analysts to another model.")
    parser.add_argument("model", help="the new model, such as gemini-3.5-flash-lite")
    parser.add_argument("--config", type=Path, default=Path.home() / ".bosun" / "service" / "coordinator.json")
    args = parser.parse_args(argv)
    try:
        result = change_model(args.config.expanduser(), args.model)
    except ValueError as exc:
        print(f"bosun: model not changed: {exc}", file=sys.stderr)
        return 1
    print(f"Saved: the next report asks {result['person']} to approve a root naming {result['to']} "
          f"instead of {result['from']}. No new report starts until then.")
    if result["endpoints"]:
        print("The person's envelope must allow the new model first. On the Purser machine:\n"
              f"  purser-admin envelope change {result['person']} --add-endpoint '{result['endpoints']['new']}' "
              f"--remove-endpoint '{result['endpoints']['old']}'")
    return 0


def scope_for(report: Report, *, lifetime: float, reports: int, accounts=()) -> dict:
    """The exact scope a coordinator asks for: the same at setup and at every renewal."""
    model = bool(report.model_turns())
    scope = {"ops": ["derive", "read", "send", "write"] + (["http"] if model else []),
             "objects": sorted(report.objects()),
             "recipients": sorted({report.recipient, report.grant_recipient}),
             "expires_in": lifetime,
             "budget": reports * (2 * report.model_calls + 1 if model else 1)}
    if report.model_operation:
        scope["operations"] = [operation_entry(report.model_operation)]
    elif model:
        scope["endpoints"] = [report.model_endpoint]
    if accounts:  # a person's own mail account is used only when its name is in the grant
        scope["accounts"] = sorted(accounts)
    return scope


def _check(vulnerabilities):
    if set(vulnerabilities) - VULNERABILITIES:
        raise ValueError("unknown signed setup vulnerable control")


def _request(client, person, scope, idem, vulnerabilities, attempt_file=None):
    """Ask once; after a lost reply, ask again under the SAME operation ID (the gateway replays it)."""
    for attempt in range(3):
        key = idem if attempt == 0 or "renew_new_idem" not in vulnerabilities else f"{idem}-retry{attempt}"
        try:
            return client.call("root.request", None, {"person": person, "scope": scope, "idem": key})
        except ReplyLost:
            client.close()
            continue
    raise ReplyLost("root.request: no reply after three tries; rerun with the same operation ID")


def _adoptable(status, *, peer, person, scope, vulnerabilities) -> bool:
    if "adopt_unchecked" in vulnerabilities:
        return bool(status.get("handle"))
    return (status.get("status") == "approved" and status.get("requester") == peer
            and status.get("person") == person and canonical(status.get("scope")) == canonical(scope)
            and status.get("grant_status") == "active" and isinstance(status.get("handle"), str))


def await_approval(client, request, *, peer, person, scope, wait, vulnerabilities=(), sleep=time.sleep,
                   clock=time.monotonic):
    """Poll the request's status until it can be adopted, is refused, or `wait` passes."""
    deadline = clock() + wait
    while True:
        status = client.call("root.status", None, {"request": request})
        if _adoptable(status, peer=peer, person=person, scope=scope, vulnerabilities=vulnerabilities):
            return status
        if status.get("status") in ("declined", "expired", "used"):
            raise PermissionError(f"root request {request} was {status['status']}; ask again")
        if status.get("status") == "approved":  # approved, but not what was asked for
            raise PermissionError("the approved grant doesn't match this coordinator's exact request")
        if clock() >= deadline:
            raise Waiting(f"root request {request} is waiting for {person}'s approval")
        sleep(POLL_SECONDS)


# ---- setup ----

def setup(state, directory, *, person, recipient, invitation, input_a=None, input_b=None,
          prefix="bosun", grant_recipient="approval-required@bosun.invalid", lifetime=MAX_LIFETIME,
          reports=7, model_endpoint="", model_calls=1, model=None, accounts=(), address=None, confirmed_send=False,
          wait=280.0, vulnerabilities=(), sleep=time.sleep):
    """Admit, request and adopt. Rerunnable: it resumes from setup.json, never re-requesting.

    `model` is a typed model, {"op": "gemini.generate", "origin", "model", "max_output_tokens"}:
    a signed root can't grant raw access to an endpoint a typed operation covers (D32-C2).
    """
    _check(vulnerabilities)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", prefix):
        raise ValueError("invalid document prefix")
    if not math.isfinite(lifetime) or not 60 < lifetime <= MAX_LIFETIME:
        raise ValueError("root lifetime must be over 60 seconds and at most 7 days")
    if type(reports) is not int or not 1 <= reports <= 100:
        raise ValueError("reports must be between 1 and 100")
    if recipient == grant_recipient and not confirmed_send:
        raise ValueError("in-grant real mail needs explicit --confirm-send")
    report = Report("pending", **{k: prefix + "-" + v for k, v in
        (("input_a", "input-a"), ("input_b", "input-b"), ("draft_a", "draft-a"),
         ("draft_b", "draft-b"), ("report", "report"))}, recipient=recipient,
        grant_recipient=grant_recipient, model_endpoint=model_endpoint, model_calls=model_calls,
        model_operation=model)
    report.validate()
    directory = Path(directory).expanduser().resolve()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    config_path, progress = directory / "coordinator.json", directory / "setup.json"
    if config_path.exists():
        raise ValueError("already enrolled; use coordinator.json (renewal asks for a fresh root)")
    operator = Admin(state)
    known = read_bundle(progress) if progress.exists() else {"phase": "starting", "person": person,
                                                             "state": str(operator.state)}
    if known.get("person") != person:
        raise ValueError("setup.json belongs to another person's setup")

    def phase(value, **fields):
        known.update(phase=value, **fields)
        secret_file(progress, known)

    status = operator("status")
    if status.get("root_authority", {}).get("mode") != "signed":
        raise ValueError("this service isn't in signed mode; use service_setup for interim roots")
    pin = status["certificate_sha256"]
    endpoint = address or "127.0.0.1:" + status["remote"].rsplit(":", 1)[1]
    scope = scope_for(report, lifetime=lifetime, reports=reports, accounts=accounts)

    if "key" not in known:  # documents, then enrollment with the person's invitation
        invite = invitation if isinstance(invitation, dict) else json.loads(Path(invitation).read_text())
        if invite.get("certificate_sha256") != pin and "invitation_pin_unchecked" not in vulnerabilities:
            raise ValueError("the invitation names another gateway's certificate than this service's")
        documents = {report.input_a: Path(input_a).read_bytes() if input_a else b"first input",
                     report.input_b: Path(input_b).read_bytes() if input_b else b"second input",
                     report.draft_a: b"", report.draft_b: b"", report.report: b""}
        for name, data in documents.items():
            if name in known.get("documents", []):
                continue
            if len(data) > 65536:
                raise ValueError("input exceeds report's 64 KiB bound")
            source = directory / (name + ".input")
            source.write_bytes(data)
            os.chmod(source, 0o600)
            phase("adding_document", object=name)
            operator("doc", "add", name, source, "--owner", person)
            phase("added_document", documents=known.get("documents", []) + [name])
        raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        phase("enrolling", key=encode(raw), address=endpoint)  # the key first: a lost reply can't orphan it
        client, enrolled = WireClient.enroll(endpoint, pin, invite["code"], key_bytes=raw)
        phase("enrolled", peer=client.peer)
        client.close()
    raw_key = known["key"]
    client = connect({"address": endpoint, "pin": pin, "peer": known["peer"], "key": raw_key})
    try:
        client.negotiate()
        if "request" not in known:
            idem = f"{known['peer']}-setup"
            phase("requesting", idem=idem)
            reply = _request(client, person, scope, idem, vulnerabilities)
            phase("requested", request=reply["request"], scope=reply["scope"])
        status = await_approval(client, known["request"], peer=known["peer"], person=person,
                                scope=known["scope"], wait=wait, vulnerabilities=vulnerabilities, sleep=sleep)
        report_config = asdict(report)
        report_config.pop("parent")
        config = {"address": endpoint, "pin": pin, "peer": known["peer"], "key": raw_key,
                  "parent": status["handle"], "effect_seconds": client.timing.bounds, **report_config}
        secret_file(directory / "authority.json", authority_record(person, scope, status, lifetime, reports))
        secret_file(config_path, config)
        phase("complete", request=known["request"])
        return config_path
    finally:
        client.close()


def authority_record(person, scope, status, lifetime, reports):
    return {"schema": 1, "mode": "signed", "person": person, "scope": scope, "lifetime": lifetime,
            "reports": reports, "request": status["request"], "grant": status["grant"],
            "renewal": None}


# ---- renewal ----

def ensure_authority(config_path, *, active_run=False, wait=280.0, vulnerabilities=(), sleep=time.sleep):
    """Before a new run: renew a signed coordinator's root if fewer than 24 hours are left.

    Returns {"state": "interim" | "current" | "renewed" | "waiting", ...}. "waiting"
    means a renewal is asked for and not yet approved, or the root has run out.
    """
    _check(vulnerabilities)
    config_path = Path(config_path)
    authority_path = config_path.parent / "authority.json"
    if not authority_path.exists():
        return {"state": "interim"}
    if active_run and "renew_while_running" not in vulnerabilities:
        return {"state": "current", "detail": "a run is unfinished; renewal waits until it ends"}
    authority = read_bundle(authority_path)
    config = configuration(config_path)
    client = connect(config)
    try:
        client.negotiate()
        described = client.describe(config["parent"])
        left = described.get("expires_in", 0) if described.get("status") == "active" else 0
        if left > RENEW_BEFORE and authority.get("renewal") is None:
            return {"state": "current", "expires_in": left}
        renewal = authority.get("renewal") or {"attempt": 1}
        if "request" not in renewal:
            idem = f"{config['peer']}-renew-{authority['grant']}-{renewal['attempt']}"
            renewal.update(idem=idem)
            authority["renewal"] = renewal
            secret_file(authority_path, authority)  # the ID before the wire: a retry reuses it
            reply = _request(client, authority["person"], authority["scope"], idem, vulnerabilities)
            renewal.update(request=reply["request"], scope=reply["scope"])
            secret_file(authority_path, authority)
        try:
            status = await_approval(client, renewal["request"], peer=config["peer"], person=authority["person"],
                                    scope=renewal["scope"], wait=wait, vulnerabilities=vulnerabilities,
                                    sleep=sleep)
        except PermissionError as refused:  # declined or lapsed: the next tick asks again, as a new attempt
            authority["renewal"] = {"attempt": renewal["attempt"] + 1}
            secret_file(authority_path, authority)
            return {"state": "waiting", "detail": str(refused), "expires_in": left}
        except Waiting as pending:
            return {"state": "waiting", "detail": str(pending), "expires_in": left}
        config["parent"] = status["handle"]
        take_model(config, renewal["scope"])  # a changed model applies only now, once approved
        secret_file(config_path, config)  # the new root, used from the next run
        authority.update(request=status["request"], grant=status["grant"], renewal=None)
        secret_file(authority_path, authority)
        return {"state": "renewed", "grant": status["grant"]}
    except PurserError as refused:
        return {"state": "waiting", "detail": f"{refused.code}: {refused.reason}"}
    finally:
        client.close()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["model"]:
        return model_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", type=Path, required=True, help="the Purser service's state directory")
    parser.add_argument("--directory", type=Path, default=Path.home() / ".bosun" / "service")
    parser.add_argument("--person", required=True)
    parser.add_argument("--recipient", required=True, help="the person's inbox")
    parser.add_argument("--invitation", type=Path, required=True,
                        help="the JSON purser_person.py invite-client printed (zero operations)")
    for name in ("input-a", "input-b"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--prefix", default="bosun")
    parser.add_argument("--grant-recipient", default="approval-required@bosun.invalid")
    parser.add_argument("--lifetime", type=float, default=MAX_LIFETIME)
    parser.add_argument("--reports", type=int, default=7)
    parser.add_argument("--model", help="a Gemini model the analysts may call through Purser's typed "
                        "gemini.generate (its key is set with purser-admin, never here)")
    parser.add_argument("--model-origin", default=GEMINI_ORIGIN)
    parser.add_argument("--model-endpoint", default="", help="a raw model endpoint, for an API no typed "
                        "operation covers (Purser refuses one for Gemini under a signed root)")
    parser.add_argument("--max-output-tokens", type=int, default=MAX_OUTPUT_TOKENS)
    parser.add_argument("--model-calls", type=int, help="model calls per analyst per report (default 2)")
    parser.add_argument("--accounts", default="", help="comma-separated owner/label accounts the coordinator "
                        "may use, such as the person's mail account")
    parser.add_argument("--address")
    parser.add_argument("--confirm-send", action="store_true")
    parser.add_argument("--wait", type=float, default=280.0, help="seconds to wait for the approval")
    args = vars(parser.parse_args(argv))
    args["confirmed_send"] = args.pop("confirm_send")
    args["accounts"] = [a for a in args["accounts"].split(",") if a]
    origin, tokens = args.pop("model_origin"), args.pop("max_output_tokens")
    if args["model"]:
        args["model"] = {"op": "gemini.generate", "origin": origin, "model": args["model"],
                         "max_output_tokens": tokens}
    args["model_calls"] = args["model_calls"] or (2 if args["model"] else 1)
    print("Asking for the coordinator's authority. Approve the request on your phone or device helper.")
    try:
        path = setup(**args)
    except Waiting as pending:
        print(f"Not yet: {pending}. Rerun the same command to keep waiting; nothing is asked twice.")
        return 2
    print(f"Enrolled under a person-signed root. Coordinator configuration: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
