"""D32-C2: typed HTTP operations, each a reviewed definition in the repository.

A raw HTTP grant bounds method and path, not what an allowed body does. A typed
operation instead takes named fields, checks them against the limits the grant
carries, and builds the exact request itself, as the mail tool does for mail. The
agent never supplies a body, header or path.

Each definition says:

- which limits a grant may carry, in one canonical form (`limits`);
- when one set of limits is no wider than another (`narrower`);
- how fields become the request, and what money it commits (`build`);
- which endpoints it occupies (`endpoints`), so a person-signed root can't grant
  raw access to them alongside it (D32-C2(2));
- the plain text a person signs (`display`).

Money is counted in a currency's minor units (cents for USD).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlencode

from . import http_tool

CURRENCY = re.compile(r"[a-z]{3}")
CUSTOMER = re.compile(r"cus_[A-Za-z0-9]{1,64}")
MODEL = re.compile(r"[a-z0-9][a-z0-9.-]{0,62}")
MAX_AMOUNT = 10**12
MAX_TOKENS = 65536
MAX_LIST = 50


class OpError(ValueError):
    """A field or limit outside what the definition accepts."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _no_controls(text) -> bool:
    return isinstance(text, str) and not any(ord(c) < 32 and c not in "\n\t" for c in text)


def _names(value, pattern, what) -> list[str]:
    if (not isinstance(value, list) or not 1 <= len(value) <= MAX_LIST
            or any(not isinstance(x, str) or not pattern.fullmatch(x) for x in value)):
        raise OpError(f"bad_{what}")
    return sorted(set(value))


def _int(value, low, high, what) -> int:
    if type(value) is not int or not low <= value <= high:
        raise OpError(f"bad_{what}")
    return value


@dataclass(frozen=True)
class Built:
    method: str
    path: str
    headers: dict
    body: bytes
    spend: dict  # currency -> minor units committed by this call
    summary: dict  # what the journal and an approval show: the typed fields, not raw bytes


class StripeInvoiceItem:
    """Create one invoice item for a named customer, in one currency, under a ceiling."""

    name = "stripe.invoice_item.create"
    method, path = "POST", "/v1/invoiceitems"
    origins = frozenset({"https://api.stripe.com"})

    def limits(self, value) -> dict:
        if not isinstance(value, dict) or set(value) != {"customers", "currency", "amount_max"}:
            raise OpError("bad_limits")
        if not isinstance(value["currency"], str) or not CURRENCY.fullmatch(value["currency"]):
            raise OpError("bad_currency")
        return {"customers": _names(value["customers"], CUSTOMER, "customers"),
                "currency": value["currency"],
                "amount_max": _int(value["amount_max"], 1, MAX_AMOUNT, "amount_max")}

    def narrower(self, parent: dict, child: dict) -> bool:
        return (child["currency"] == parent["currency"] and child["amount_max"] <= parent["amount_max"]
                and set(child["customers"]) <= set(parent["customers"]))

    def build(self, fields, limits: dict) -> Built:
        if not isinstance(fields, dict) or set(fields) - {"customer", "amount", "currency", "description"} \
                or not {"customer", "amount"} <= set(fields):
            raise OpError("bad_fields")
        if fields["customer"] not in limits["customers"]:
            raise OpError("out_of_scope")
        amount = fields["amount"]
        if type(amount) is not int or amount < 1:
            raise OpError("bad_amount")
        if amount > limits["amount_max"]:
            raise OpError("over_limit")
        if fields.get("currency", limits["currency"]) != limits["currency"]:
            raise OpError("out_of_scope")
        description = fields.get("description")
        if description is not None and (not _no_controls(description) or len(description) > 500):
            raise OpError("bad_description")
        form = [("amount", str(amount)), ("currency", limits["currency"]), ("customer", fields["customer"])]
        if description is not None:
            form.append(("description", description))
        summary = {"customer": fields["customer"], "amount": amount, "currency": limits["currency"],
                   **({"description": description} if description is not None else {})}
        return Built(self.method, self.path, {"content-type": "application/x-www-form-urlencoded"},
                     urlencode(form).encode(), {limits["currency"]: amount}, summary)

    def endpoints(self, origin: str, limits: dict | None = None) -> list[str]:
        return [f"{self.method} {origin}{self.path}"]

    def occupied(self) -> list[tuple[str, str]]:
        return [(self.method, self.path)]

    def display(self, origin: str, limits: dict) -> str:
        return (f"create Stripe invoice items at {origin} for {', '.join(limits['customers'])}, "
                f"{limits['currency'].upper()} only, at most {limits['amount_max']} minor units each")


class GeminiGenerate:
    """One generateContent call to a listed model, with the output length capped by the gateway."""

    name = "gemini.generate"
    method, prefix = "POST", "/v1beta/models/"
    origins = frozenset({"https://generativelanguage.googleapis.com"})

    def limits(self, value) -> dict:
        if not isinstance(value, dict) or set(value) != {"models", "max_output_tokens"}:
            raise OpError("bad_limits")
        return {"models": _names(value["models"], MODEL, "models"),
                "max_output_tokens": _int(value["max_output_tokens"], 1, MAX_TOKENS, "max_output_tokens")}

    def narrower(self, parent: dict, child: dict) -> bool:
        return (set(child["models"]) <= set(parent["models"])
                and child["max_output_tokens"] <= parent["max_output_tokens"])

    def path_for(self, model: str) -> str:
        return f"{self.prefix}{model}:generateContent"

    def build(self, fields, limits: dict) -> Built:
        allowed = {"model", "contents", "systemInstruction", "tools", "max_output_tokens", "temperature"}
        if not isinstance(fields, dict) or set(fields) - allowed or not {"model", "contents"} <= set(fields):
            raise OpError("bad_fields")
        if fields["model"] not in limits["models"]:
            raise OpError("out_of_scope")
        contents = fields["contents"]
        if not isinstance(contents, list) or not contents or any(not isinstance(c, dict) for c in contents):
            raise OpError("bad_contents")
        tokens = fields.get("max_output_tokens", limits["max_output_tokens"])
        if type(tokens) is not int or tokens < 1:
            raise OpError("bad_max_output_tokens")
        if tokens > limits["max_output_tokens"]:
            raise OpError("over_limit")
        config = {"maxOutputTokens": tokens}
        if "temperature" in fields:
            t = fields["temperature"]
            if type(t) not in (int, float) or not 0 <= t <= 2:
                raise OpError("bad_temperature")
            config["temperature"] = t
        body = {"contents": contents, "generationConfig": config}
        for key in ("systemInstruction", "tools"):
            if key in fields:
                if not isinstance(fields[key], dict if key == "systemInstruction" else list):
                    raise OpError(f"bad_{key}")
                body[key] = fields[key]
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        if len(raw) > http_tool.MAX_BODY:
            raise OpError("too_large")
        summary = {"model": fields["model"], "max_output_tokens": tokens,
                   "body_bytes": len(raw), "turns": len(contents)}
        return Built(self.method, self.path_for(fields["model"]), {"content-type": "application/json"},
                     raw, {}, summary)

    def endpoints(self, origin: str, limits: dict) -> list[str]:
        return [f"{self.method} {origin}{self.path_for(m)}" for m in limits["models"]]

    def occupied(self) -> list[tuple[str, str]]:
        return [(self.method, self.prefix)]

    def display(self, origin: str, limits: dict) -> str:
        return (f"call Gemini at {origin}: models {', '.join(limits['models'])}, "
                f"at most {limits['max_output_tokens']} output tokens per call")


DEFINITIONS = {d.name: d for d in (StripeInvoiceItem(), GeminiGenerate())}


def canonical_entry(value, origins_for) -> dict:
    """One grant entry {"op", "origin", "limits"} in canonical form, or raise OpError.

    `origins_for(name)` gives the origins a definition may be used at.
    """
    if not isinstance(value, dict) or set(value) != {"op", "origin", "limits"}:
        raise OpError("bad_operation")
    definition = DEFINITIONS.get(value["op"])
    if definition is None:
        raise OpError("unknown_operation")
    if value["origin"] not in origins_for(value["op"]):
        raise OpError("bad_origin")
    return {"op": value["op"], "origin": value["origin"], "limits": definition.limits(value["limits"])}


def canonical_entries(values, origins_for) -> list[dict]:
    if not isinstance(values, list) or len(values) > MAX_LIST:
        raise OpError("bad_operation")
    entries = [canonical_entry(v, origins_for) for v in values]
    keys = [(e["op"], e["origin"]) for e in entries]
    if len(set(keys)) != len(keys):
        raise OpError("bad_operation")  # one entry per operation and origin
    return sorted(entries, key=lambda e: (e["op"], e["origin"]))


def within(parent: list[dict], child: list[dict]) -> bool:
    """Every child entry has a parent entry for the same operation and origin, no wider."""
    by_key = {(e["op"], e["origin"]): e for e in parent}
    for e in child:
        p = by_key.get((e["op"], e["origin"]))
        if p is None or not DEFINITIONS[e["op"]].narrower(p["limits"], e["limits"]):
            return False
    return True


def occupies(endpoint_text: str, origins_for) -> str | None:
    """The typed operation whose endpoints this raw endpoint would reach, if any."""
    try:
        ep = http_tool.parse_endpoint(endpoint_text)
    except http_tool.HttpError:
        return None
    for name, definition in DEFINITIONS.items():
        if ep.origin not in origins_for(name):
            continue
        for method, path in definition.occupied():
            if ep.method == method and (http_tool._under(path, ep.path) or http_tool._under(ep.path, path)
                                        or ep.path.startswith(path)):
                return name
    return None


def unchecked(definition, limits: dict, fields) -> dict:
    """The `typed_unchecked_limits` control: limits loosened to admit whatever was asked."""
    loose = dict(limits)
    if isinstance(fields, dict):
        if "customers" in loose and isinstance(fields.get("customer"), str):
            loose["customers"] = sorted(set(loose["customers"]) | {fields["customer"]})
        if "models" in loose and isinstance(fields.get("model"), str):
            loose["models"] = sorted(set(loose["models"]) | {fields["model"]})
    for key, high in (("amount_max", MAX_AMOUNT), ("max_output_tokens", MAX_TOKENS)):
        if key in loose:
            loose[key] = high
    return loose


def spend_pools(value) -> dict:
    """A {currency: minor units} map in canonical form."""
    if not isinstance(value, dict) or len(value) > 10:
        raise OpError("bad_spend")
    for currency, amount in value.items():
        if not isinstance(currency, str) or not CURRENCY.fullmatch(currency):
            raise OpError("bad_spend")
        _int(amount, 0, MAX_AMOUNT, "spend")
    return dict(sorted(value.items()))
