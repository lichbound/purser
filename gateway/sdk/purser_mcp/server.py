"""An MCP server that is one Purser agent (D29): tools for a model, authority from a grant.

    python3 -m purser_mcp --identity agent.json --task weekly-report

Speaks the Model Context Protocol over stdio: one JSON-RPC 2.0 message per
line, nothing else on stdout (logs go to stderr). Any MCP client can use
it, Claude Code and Claude Desktop among them.

The server holds the agent's enrollment (its own key, made when it enrolled
with an invitation) and calls Purser through the SDK. The model sees tools,
never a handle or a key, and can do only what the grant allows: Purser
checks every call, composes every mail, and adds every credential itself.

**Operation IDs come from content** (D29). A tool call's ID is a hash of the
task name, the tool, and its exact arguments. Repeating an identical call
(after a lost reply, or a confused model) returns the first result and acts
once. A deliberate second, identical effect sets `repeat` to 1, 2, and so
on. Each effect's result names its `operation_id`, for `check_outcome`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from typing import Any, Callable

from purser_client import (AccessSession, Client, Identity, NotSent, PurserError, ReplyLost,
                           Unsupported, default_access_path, stable_id)
from purser_client.access import VULNERABILITIES as ACCESS_VULNERABILITIES

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER = {"name": "purser", "version": "1"}
TEXT_LIMIT = 20_000  # characters of a document or response body shown to the model

# Vulnerable controls, for tests only: each removes one protection.
VULNERABILITIES = ACCESS_VULNERABILITIES | frozenset({
    "random_operation_ids",  # each call gets a fresh ID: a retried call acts again
    "handles_in_output",     # the agent's handle appears in what the model sees
})

INSTRUCTIONS = """You act through Purser, an authority gateway. Every tool call is checked against \
the grant a person gave this task: which documents, recipients, and web endpoints, how many \
sends, and until when. Call purser_authority to see it. A refusal means the grant doesn't allow \
it; don't try to get around it. For one exact action outside the grant, ask the person with \
request_approval, wait for them, then make the call with the approval ID. It can't add a kind of \
action the grant lacks, and it lapses after 5 minutes. For something you'll need again, or a kind \
of action you don't have, use request_access if it's offered. If either is refused as out_of_scope, \
the person can't allow it as things stand: stop, and tell them what you needed.

To add a file, use create_document, inside the folder "creates" names. If "creates" is null, no file \
can be added: ask for it with request_access. Files can't be renamed or deleted here.

An "uncertain" outcome means the effect may have happened. Never redo it with different \
content. Repeating the identical call is always safe: it returns the first result. To do the \
same thing twice on purpose, set repeat."""


def _schema(properties: dict, required=()) -> dict:
    return {"type": "object", "properties": properties, "required": list(required),
            "additionalProperties": False}


_REPEAT = {"type": "integer", "minimum": 0, "description":
           "0 (default) for this effect; 1, 2, ... only to do an identical effect again on purpose"}
_ADDRESSES = {"type": "array", "items": {"type": "string"}}

# The gateway's typed operations (D32-C2), with an example of each one's limits (what a person
# signs) and fields (what a call gives). The SDK imports nothing from the gateway, so a test
# holds these against its definitions.
OPERATIONS = {
    "github.issue.create": {
        "origin": "https://api.github.com", "limits": {"repos": ["owner/name"]},
        "fields": {"repo": "owner/name", "title": "Title", "body": "optional"}},
    "github.issue.comment": {
        "origin": "https://api.github.com", "limits": {"repos": ["owner/name"]},
        "fields": {"repo": "owner/name", "number": 12, "body": "Comment on an issue or pull request"}},
    "github.pull.create": {
        "origin": "https://api.github.com", "limits": {"repos": ["owner/name"], "bases": ["main"]},
        "fields": {"repo": "owner/name", "head": "existing-branch", "base": "main", "title": "Title",
                   "body": "optional", "draft": True}},
    "stripe.invoice_item.create": {
        "origin": "https://api.stripe.com",
        "limits": {"customers": ["cus_123"], "currency": "usd", "amount_max": 5000},
        "fields": {"customer": "cus_123", "amount": 1200, "description": "optional"}},
    "gemini.generate": {
        "origin": "https://generativelanguage.googleapis.com",
        "limits": {"models": ["gemini-model-name"], "max_output_tokens": 1024},
        "fields": {"model": "gemini-model-name", "contents": [{"role": "user", "parts": [{"text": "Hello"}]}],
                   "systemInstruction": {"parts": [{"text": "optional"}]}, "max_output_tokens": 512,
                   "temperature": 0.2}},
}


def _examples(part: str) -> str:
    return "; ".join(f"{op} {json.dumps(o[part])}" for op, o in OPERATIONS.items())


_TYPED = {"type": "array", "maxItems": 50, "description":
          "Typed operations to ask for, with 'http' in ops; one entry per operation. Services that have one "
          "(GitHub, Stripe, Gemini) refuse plain endpoints. Limits by operation: " + _examples("limits"),
          "items": _schema({"op": {"type": "string", "enum": list(OPERATIONS)},
                            "origin": {"type": "string", "enum": sorted({o["origin"] for o in OPERATIONS.values()})},
                            "limits": {"type": "object"}}, ["op", "origin", "limits"])}

_SCOPE = _schema({
    "ops": {"type": "array", "items": {"type": "string", "enum": ["read", "write", "send", "http", "derive"]}},
    "objects": _ADDRESSES, "endpoints": _ADDRESSES, "accounts": _ADDRESSES,
    "recipients": {**_ADDRESSES, "description": "Mail addresses, or @domain for anyone at exactly that "
                   "domain (never subdomains). The person's envelope must allow each one."},
    "writes": {"type": ["array", "null"], "items": {"type": "string"}},
    "pins": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 1}},
    "creates": {**_schema({"folder": {"type": "string"},
                           "max": {"type": "integer", "minimum": 1, "maximum": 200}}, ["folder", "max"]),
                "description": "One folder to add new files to, with 'write' in ops, and how many: "
                "{\"folder\": \"proj:src/\", \"max\": 20}, or \"proj:\" for the whole mapped folder. "
                "The files you add join this grant."},
    "expires_in": {"type": "number", "exclusiveMinimum": 0, "maximum": 604800},
    "budget": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807},
    "max_recipients": {"type": ["integer", "null"], "minimum": 1, "maximum": 200},
    "max_reads": {"type": "integer", "minimum": 0, "description":
                  "Document reads in all, shared with every delegate. Omit for no limit."},
    "operations": _TYPED,
    "spend": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}, "description":
              "Money the operations may commit in all, by currency, in minor units: {\"usd\": 5000} is $50."},
}, ["ops", "expires_in", "budget"])

ACCESS_TOOLS = [
    {"name": "request_access", "description": "Ask a named person for exact, finite task authority. "
     "This creates no authority and never adopts it. The person decides on their own device. "
     "Identical requests return the same request, even after expiry; repeat starts a deliberate renewal.",
     "inputSchema": _schema({"person": {"type": "string"}, "scope": _SCOPE, "repeat": _REPEAT},
                            ["person", "scope"])},
    {"name": "access_status", "description": "Read this task's access request: pending, approved, "
     "declined or expired, plus the issued grant's current status. Reading never adopts authority.",
     "inputSchema": _schema({"request": {"type": "string"}}, ["request"])},
    {"name": "adopt_access", "description": "Explicitly use an approved, currently active request "
     "for future work. Existing operations and uncertain effects keep their original authority. "
     "This never approves a request or renews authority.",
     "inputSchema": _schema({"request": {"type": "string"}}, ["request"])},
]

TOOLS = [
    {"name": "purser_authority", "description": "What this task may do: operations, documents, "
     "recipients, accounts, web endpoints, typed operations and their limits, the folder you may add "
     "files to and how many are left (creates), and the sends, reads, "
     "spend (minor units) and time left.", "inputSchema": _schema({})},
    {"name": "read_document", "description": "Read a document by its object ID (latest, or a version). "
     f"At most {TEXT_LIMIT} characters come back; if truncated is true, read on from next_start, giving the "
     "same version, until it isn't. Never write back a document you haven't read to its end.",
     "inputSchema": _schema({"object": {"type": "string"}, "version": {"type": "integer", "minimum": 1},
                             "start": {"type": "integer", "minimum": 0, "description":
                                       "The character to start from. 0 (default) is the beginning."}},
                            ["object"])},
    {"name": "create_document", "description": "Add a new file in the folder the grant allows (creates in "
     "purser_authority), such as proj:src/new.py. Folders it needs are made. It never replaces a file: "
     "one that exists is refused as a conflict. Afterwards read and write it like any document.",
     "inputSchema": _schema({"object": {"type": "string"}, "text": {"type": "string"}, "repeat": _REPEAT},
                            ["object", "text"])},
    {"name": "write_document", "description": "Publish a new version of a document. expect_version is "
     "the version you read; if it moved, the write is refused as a conflict.",
     "inputSchema": _schema({"object": {"type": "string"}, "text": {"type": "string"},
                             "expect_version": {"type": "integer", "minimum": 1}, "repeat": _REPEAT},
                            ["object", "text", "expect_version"])},
    {"name": "send_mail", "description": "Send an email. Purser composes it from these fields. "
     "Recipients outside the grant need an approval (request_approval first).",
     "inputSchema": _schema({"to": _ADDRESSES, "cc": _ADDRESSES, "bcc": _ADDRESSES,
                             "subject": {"type": "string"}, "body": {"type": "string"},
                             "attachments": {"type": "array", "items": _schema(
                                 {"object": {"type": "string"}, "version": {"type": "integer"}},
                                 ["object"])},
                             "account": {"type": "string"}, "approval": {"type": "string"}, "repeat": _REPEAT},
                            ["to", "subject", "body"])},
    {"name": "http_request", "description": "Call a web API endpoint the grant allows. Purser adds "
     "the credential; you never see it. 'accepted' means delivered; check service for the answer.",
     "inputSchema": _schema({"method": {"type": "string"}, "url": {"type": "string"},
                             "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                             "body": {"type": "string"}, "account": {"type": "string"}, "approval": {"type": "string"},
                             "repeat": _REPEAT}, ["method", "url"])},
    {"name": "call_operation", "description": "A typed operation the grant allows, such as "
     "stripe.invoice_item.create or gemini.generate. Give its named fields; Purser checks them against "
     "the grant's limits and builds the request itself. purser_authority lists the operations and limits. "
     "Fields by operation: " + _examples("fields"),
     "inputSchema": _schema({"op": {"type": "string"}, "fields": {"type": "object"},
                             "origin": {"type": "string"}, "account": {"type": "string"},
                             "repeat": _REPEAT}, ["op", "fields"])},
    {"name": "request_approval", "description": "Ask the person to approve one exact effect outside "
     "the grant. op is send_mail, http_request, or write_document; args are that tool's arguments "
     "(without approval or repeat). The person sees exactly what will happen.",
     "inputSchema": _schema({"op": {"type": "string", "enum": ["send_mail", "http_request",
                                                                "write_document"]},
                             "args": {"type": "object"}, "repeat": _REPEAT}, ["op", "args"])},
    {"name": "approval_status", "description": "Whether the person has decided: pending, approved, "
     "declined, used, expired. wait_seconds (up to 120) waits for a decision.",
     "inputSchema": _schema({"approval": {"type": "string"},
                             "wait_seconds": {"type": "number", "minimum": 0, "maximum": 120}},
                            ["approval"])},
    {"name": "check_outcome", "description": "What became of an effect, by the operation_id a tool "
     "returned: accepted, failed, cancelled, uncertain, or none (never made).",
     "inputSchema": _schema({"operation_id": {"type": "string"}}, ["operation_id"])},
]
_WIRE_OP = {"send_mail": "mail.send", "http_request": "http.send", "write_document": "obj.write"}


class ToolError(Exception):
    """Shown to the model as a failed tool call (isError), not a protocol error."""


class PurserMCP:
    def __init__(self, client: Client, task: str, vulnerabilities=(), *, access=None):
        unknown = set(vulnerabilities) - VULNERABILITIES
        if unknown:
            raise ValueError(f"unknown vulnerabilities: {sorted(unknown)}")
        self.client, self.task = client, task
        self.access = access
        self.vulns = frozenset(vulnerabilities)
        stable_id(task)  # the task name must be a valid ID part
        self.handlers: dict[str, Callable[[dict], Any]] = {
            "purser_authority": self._authority, "read_document": self._read,
            "write_document": self._write, "create_document": self._create, "send_mail": self._mail, "http_request": self._http,
            "call_operation": self._operation,
            "request_approval": self._request_approval, "approval_status": self._approval_status,
            "check_outcome": self._check_outcome}
        if self.access is not None:
            self.handlers.update(request_access=self._request_access, access_status=self._access_status,
                                 adopt_access=self._adopt_access)

    def _request_access(self, a):
        return self.access.request(a["person"], a["scope"], idem=self.operation_id("request_access", a))

    def _access_status(self, a):
        return self.access.status(a["request"])

    def _adopt_access(self, a):
        return self.access.adopt(a["request"])

    def _mutation_handle(self, idem, kind, approval=None):
        if self.access is None:
            return {}  # compatibility for callers embedding the original in-memory facade
        chosen = self.access.approval_handle(approval) if approval else None
        return {"handle": self.access.bind(idem, kind, handle=chosen)}

    def _first_access(self) -> dict | None:
        """Take up the access the person picked for this agent, once they've signed it. A gateway that
        can't answer now is asked again at the next call; the tool itself reports what's wrong."""
        if self.access is None:
            return None
        try:
            return self.access.first()
        except (PurserError, ReplyLost, NotSent, OSError):
            return None

    # ---- operation IDs from content ------------------------------------------

    def operation_id(self, tool: str, args: dict) -> str:
        content = {k: v for k, v in args.items() if k != "repeat"}
        digest = hashlib.sha256(json.dumps([tool, content], sort_keys=True,
                                           separators=(",", ":")).encode()).hexdigest()[:32]
        parts = ["mcp", self.task, tool, digest]
        repeat = args.get("repeat", 0)
        if repeat:
            parts.append(f"r{repeat}")
        vulns = ("random_ids",) if "random_operation_ids" in self.vulns else ()
        return stable_id(*parts, vulnerabilities=vulns)

    # ---- tools -------------------------------------------------------------

    def _authority(self, a):
        first = self._first_access()
        d = self.client.describe()
        shown = {k: d.get(k) for k in ("ops", "objects", "writes", "pins", "recipients",
                                       "max_recipients", "endpoints", "operations", "creates", "sends_left",
                                       "reads_left", "spend_left", "expires_in", "status", "accounts")}
        if "handles_in_output" in self.vulns:
            shown["handle"] = self.client.handle
        if first is not None and first["status"] != "approved":
            shown["first_access"] = {k: first[k] for k in ("person", "status", "scope")} | {"meaning": (
                "The person picked this access when they connected you. " + (
                    "It waits for their signature in the Purser portal, and is used once they sign."
                    if first["status"] == "pending" else
                    "They didn't sign that request in time, or declined it. Ask them before you ask for it "
                    "again with request_access."))}
        return shown

    def _read(self, a):
        doc = self.client.read(a["object"], a.get("version"))
        try:
            text = doc.data.decode("utf-8")
        except UnicodeDecodeError:
            return {"object": a["object"], "version": doc.version, "binary": True,
                    "size": len(doc.data)}
        start = a.get("start", 0)
        end = start + TEXT_LIMIT
        shown = {"object": a["object"], "version": doc.version, "text": text[start:end]}
        if start or len(text) > end:
            shown["characters"] = len(text)
        if len(text) > end:
            shown.update(truncated=True, next_start=end)
        return shown

    def _create(self, a):
        idem = self.operation_id("create_document", a)
        version = self.client.create(a["object"], a["text"].encode(), idem=idem,
                                     **self._mutation_handle(idem, "obj.create"))
        return {"object": a["object"], "version": version, "operation_id": idem}

    def _write(self, a):
        idem = self.operation_id("write_document", a)
        version = self.client.write(a["object"], a["text"].encode(), expect_version=a["expect_version"],
                                    idem=idem, **self._mutation_handle(idem, "obj.write"))
        return {"object": a["object"], "version": version, "operation_id": idem}

    def _mail(self, a):
        idem = self.operation_id("send_mail", a)
        out = self.client.mail(to=a["to"], cc=a.get("cc", ()), bcc=a.get("bcc", ()),
                               subject=a["subject"], body=a["body"],
                               attachments=a.get("attachments", ()), approval=a.get("approval"),
                               idem=idem, **self._mutation_handle(idem, "mail.send", a.get("approval")),
                               **({"account": a["account"]} if "account" in a else {}))
        return self._outcome(out, idem)

    def _http(self, a):
        idem = self.operation_id("http_request", a)
        out = self.client.http(a["method"], a["url"], headers=a.get("headers"),
                               body=a.get("body", "").encode(), approval=a.get("approval"), idem=idem,
                               **self._mutation_handle(idem, "http.send", a.get("approval")),
                               **({"account": a["account"]} if "account" in a else {}))
        return self._outcome(out, idem)

    def _operation(self, a):
        idem = self.operation_id("call_operation", a)
        extra = {k: a[k] for k in ("origin", "account") if k in a}
        out = self.client.operation(a["op"], a["fields"], idem=idem,
                                    **self._mutation_handle(idem, "op.call"), **extra)
        return self._outcome(out, idem)

    def _outcome(self, out, idem) -> dict:
        shown = {"status": out.status, "operation_id": idem}
        if out.uncertain:
            shown["meaning"] = ("It may have happened. Its allowance stays held until Purser learns "
                                "the outcome. Don't redo it differently; check_outcome later.")
        if out.response is not None:
            body = out.response.body.decode("utf-8", "replace")
            shown["response"] = {"status": out.response.status, "service": out.response.service,
                                 "body": body[:TEXT_LIMIT], "truncated": out.response.truncated
                                 or len(body) > TEXT_LIMIT}
        return shown

    def _request_approval(self, a):
        tool, args = a["op"], dict(a["args"])
        if not isinstance(args, dict) or {"approval", "repeat"} & set(args):
            raise ToolError("args are the tool's own arguments, without approval or repeat")
        idem = self.operation_id("request_approval", a)
        wire = args
        if tool == "http_request":
            wire = {**args, "body": base64.b64encode(args.get("body", "").encode()).decode()}
            wire.setdefault("headers", {})
        elif tool == "write_document":
            wire = {"object": args["object"], "expect_version": args["expect_version"],
                    "data": base64.b64encode(args["text"].encode()).decode()}
        r = self.client.request_approval(_WIRE_OP[tool], wire, idem=idem,
                                        **self._mutation_handle(idem, "approval.request"))
        if self.access is not None:
            self.access.remember_approval(r["approval"], idem)
        return {"approval": r["approval"], "expires_in": r.get("expires_in"),
                "next": "The person decides on their own device. Use approval_status, then call "
                        f"{tool} with the same arguments and approval set to this ID."}

    def _approval_status(self, a):
        wait = float(a.get("wait_seconds", 0))
        bound = self.access.approval_handle(a["approval"]) if self.access else None
        kwargs = {"handle": bound} if bound else {}
        status = (self.client.wait_for_approval(a["approval"], timeout=wait, **kwargs) if wait
                  else self.client.approval_status(a["approval"], **kwargs))
        return {"approval": a["approval"], "status": status}

    def _check_outcome(self, a):
        out = (self.access.outcome(a["operation_id"]) if self.access else
               self.client.outcome_of(a["operation_id"]))
        return {"operation_id": a["operation_id"], "status": out.status if out else "none"}

    # ---- calling a tool ---------------------------------------------------------

    def call_tool(self, name: str, args: dict) -> dict:
        """A tools/call result. Refusals and lost replies are results the model can read."""
        if name not in self.handlers:
            raise LookupError(name)
        if name != "purser_authority":  # which shows it
            self._first_access()
        try:
            payload = self.handlers[name](args or {})
            text, is_error = json.dumps(payload, indent=1), False
        except PurserError as exc:
            text, is_error = json.dumps({"refused": exc.code, "reason": exc.reason}), True
        except ReplyLost:
            text, is_error = json.dumps({"reply_lost": True, "meaning":
                "Sent, but the answer was lost. Repeat the identical call: it returns the first "
                "result and never acts twice."}), True
        except (NotSent, Unsupported, ToolError, ValueError, TypeError, KeyError, OSError) as exc:
            text, is_error = json.dumps({"error": f"{type(exc).__name__}: {exc}"}), True
        return {"content": [{"type": "text", "text": text}], "isError": is_error}

    # ---- JSON-RPC ---------------------------------------------------------------

    def handle(self, message: dict) -> dict | None:
        """One JSON-RPC message in; a response, or None for a notification."""
        method, mid = message.get("method"), message.get("id")
        if mid is None:
            return None  # notifications (initialized, cancelled): nothing to answer
        params = message.get("params") or {}
        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                result = {"protocolVersion": version,
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": SERVER, "instructions": INSTRUCTIONS + (
                              "\nFor new task authority use request_access, then access_status. "
                              "Only the person can approve on their device. After approval, "
                              "adopt_access explicitly selects it for future work. Existing "
                              "operations keep their original authority, even after expiry or "
                              "revocation; never redo uncertain work under a fresh request."
                              if self.access is not None else "")}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS + (ACCESS_TOOLS if self.access is not None else [])}
            elif method == "tools/call":
                try:
                    result = self.call_tool(params.get("name"), params.get("arguments") or {})
                except LookupError:
                    return _error(mid, -32602, f"unknown tool {params.get('name')!r}")
            else:
                return _error(mid, -32601, f"method not found: {method}")
        except Exception as exc:  # noqa: BLE001  (never let one request end the session)
            return _error(mid, -32603, f"{type(exc).__name__}: {exc}")
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def serve(self, stdin=None, stdout=None) -> None:
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        for line in stdin:
            line = line.strip().lstrip("\ufeff")  # a byte-order mark some shells add when piping
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                reply = _error(None, -32700, "parse error")
            else:
                reply = self.handle(message) if isinstance(message, dict) else \
                    _error(None, -32600, "invalid request")
            if reply is not None:
                stdout.write(json.dumps(reply) + "\n")
                stdout.flush()


def _error(mid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="purser_mcp", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--identity", required=True, help="the agent's enrollment file (owner-only)")
    ap.add_argument("--task", required=True, help="this task's name: part of every operation ID")
    ap.add_argument("--access-state", help="private task authority/retry state (default: beside identity)")
    ap.add_argument("--vulnerable", default="", help=argparse.SUPPRESS)  # tests only
    args = ap.parse_args(argv)
    vulns = tuple(v for v in args.vulnerable.split(",") if v)
    identity = Identity.load(args.identity)
    path = args.access_state or default_access_path(args.identity, args.task)
    with Client.remote(identity) as client:
        with AccessSession(client, identity, path, args.task,
                           vulnerabilities=set(vulns) & ACCESS_VULNERABILITIES) as access:
            PurserMCP(client, args.task, vulns, access=access).serve()
    return 0
