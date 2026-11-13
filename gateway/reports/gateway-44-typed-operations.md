# Gateway step 44: typed HTTP operations and spend pools

2026-11-13. Third step of [D32](../../docs/decisions.md#d32), with Matt's choices in
[D32-C2](../../docs/decisions.md#d32-c2). It answers review 65's and review 67's largest
capability gap: a raw HTTP grant bounds method and path, not what an allowed body does.
No live service, private file, credential or setting was touched. Bosun is unchanged.

## What changed

**Definitions.** `purser/operations.py` holds each typed operation as reviewed code
([protocol](../protocol.md#typed-operations-and-spend-pools-d32-c2-step-44)):

- **`stripe.invoice_item.create`** has limits of customers, one currency and a
  per-item ceiling. Fields are a customer and an amount, with an optional
  description. It builds the form-encoded request and commits that amount.
- **`gemini.generate`** has limits of models and an output-token ceiling. Fields
  are a model and contents, with optional instructions, tools, token count and
  temperature. It builds the JSON request with the gateway's own `generationConfig`.

The agent never supplies a path, header or body, so it can't add a field a
definition doesn't know (Stripe metadata, say, or a larger `maxOutputTokens`).

**Grants.** `issue_root`, `derive` and `invite` take `operations` and `spend`
(migration **11**). A delegate's operation must have a parent entry for the same
operation and origin that is no narrower. Origins come from the definitions; a lab
adds its test service through a control-channel operation the service refuses.

**Spend pools.** `spend` creates per-currency pools in minor units, shared down the
tree. A call reserves its amount at commit, in the same transaction as the durable
intent, and settles it like any send: spent on delivery, released on a clean
failure, held while uncertain. The pools-charged record a send keeps can now hold
`[pool, units]`, which `_adjust_pools` and the availability check weigh.

**The call.** `op.call` builds the request and hands it to the same path as
`http.send`, which became a thin wrapper around `_http_effect`. Operation IDs, accounts,
credential handling, redaction, idempotency keys, reconciliation and the envelope
recheck are therefore unchanged. The decision records the typed fields; for Gemini
that is a summary (model, token cap, size, turns), never the prompt.

**Signed roots.** A request may carry `operations` and `spend`. Each operation's
endpoints must lie in the person's envelope, `spend` must fit
`root_request_caps.spend`, and raw endpoints that would reach an endpoint a typed
operation occupies are refused with `typed_operation_required` (D32-C2(2)). The
signed display describes each operation and the spend in plain words.

**Clients.** `hello` advertises `typed_operations`. The SDK gains
`Client.operation(op, fields, idem=…)`; the MCP server gains a `call_operation`
tool, whose operation IDs come from the call's exact content as for every tool.

## Result

- Full gateway suite: **1146 passed** (1,129 before, plus 15 in `test_typed_operations.py` and 2 in
  `tests/process/test_typed_wire.py`). The first full run had 1,144 passing and two failures,
  both expectations this step had to update: the service's list of refused lab operations
  needed `operation.origin` (it answered `unknown_op` instead of `test_only`), and the MCP
  protocol test pins the tool list, which now has `call_operation`.
- Process suite, **three consecutive times** after those fixes: **322 passed** (338.31 s,
  398.33 s, 402.99 s).
- Bosun against this gateway, disposable file profile: **339 passed** (538.62 s).
- **21 of 21 planted bugs caught** after clean baselines (65 in-process tests across the typed
  operation, envelope and hardening files; 2 process tests), each restored byte for byte. The
  first round's survivor, a delegate given an operation or origin its parent lacks, led to a
  new case in the narrowing test.

Each of the five new protections has its own broken build in `VULNERABILITIES`. Tests observe
the request the lab web service received, not what the gateway reported.

## Limits

- Typed operations aren't approvable yet, so an effect outside the limits can't be
  approved once; the person grants new limits instead.
- Two operations exist. The Stripe one creates invoice items only; refunds,
  charges and invoices themselves have no definition and stay unreachable under a
  signed root that covers their paths.
- Spend is what the request commits. If Stripe refuses an item (4xx), the amount is
  still counted as spent, because the gateway counts delivery, as for sends. That is
  conservative: it wastes budget, never exceeds it.
- Gemini calls commit no money. Token use beyond the per-call ceiling isn't
  budgeted; the call budget and the ceiling together bound it.
- Bosun and the expense filer still use raw `http.send` under interim operator
  roots, which this step leaves alone. After cutover they must move to typed
  operations, since signed roots can't grant raw access to these endpoints.
- Not run against Stripe or Gemini; the lab web service stands in for both.
