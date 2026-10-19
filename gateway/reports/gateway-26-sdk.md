# Gateway step 26 report: the agent-side SDK (D27)

**2026-10-19.** The second half of review 65's fourth step: a small SDK that makes structured requests, stable IDs, typed uncertainty, and recovery convenient, checked by a client that isn't Bosun. Matt decided **D27**:
- the agent side only;
- operation IDs required from the caller;
- an expense filer as the second client;
- Bosun keeps its own client for now.

Before this step there were three hand-written clients of the protocol (Bosun's, the device helpers, the lab's), each with its own framing, pinning, and signing. One of them, the device's `Gateway.call`, resent any request after a connection error.

## What changed

- **`gateway/sdk/purser_client`**, about 600 lines, depending only on `cryptography` and never importing `purser` ([README](../sdk/README.md)).
  - `wire.py`: frames, the `purser-remote-v1` signed message, TLS 1.3 pinned by SHA-256 (checked before anything is sent), a local transport (an inherited socket) and a remote one (signed requests). Neither ever resends. Connecting that fails is `NotSent`; a connection that fails after sending is a lost reply.
  - `client.py`, `Client`:
    - one method per wire operation;
    - effects return a typed `Outcome`, with `uncertain` a value and `succeeded` requiring the service's 2xx;
    - refusals raise `Denied`, `Conflict`, `Unavailable` or `Malformed`;
    - a lost reply raises `ReplyLost` with its operation ID;
    - recovery through `outcome_of` and `resume`;
    - features gated by `hello`;
    - `enroll` and an owner-only `Identity` file, which also reads the earlier CLI's format.
  - **Operation IDs are required** on effects, writes, derives, and approval requests. `stable_id` makes them from the caller's names.
- **The second client, `sdk/examples/expense_filer.py`:**
  - it reads a receipt;
  - it derives a narrower handle for itself (HTTP, one endpoint, five minutes);
  - it files with an expense API through `http.send`, where the gateway holds the API's credential;
  - it asks the delegating person to approve a summary mail to someone outside its grant, then sends it.

  Every step has a stable ID made from the run's name, so the same command resumes after a crash. It uses what Bosun doesn't: HTTP reconciliation with an `Idempotency-Key`, self-delegation, and recovery by IDs alone.
- **Existing clients moved onto it:**
  - `device/purser_agent.py` (the remote agent CLI) is now built on the SDK. It no longer resends after a connection error; it reports the lost reply and its ID.
  - `harness/remote_client.py` uses the SDK's framing and signing instead of `purser.remote` and `purser.wire`, and keeps its attacker controls (weak signing, chosen sequence numbers, captured frames).
- **The SDK's vulnerable controls** (`purser_client.client.VULNERABILITIES`, tests only):
  - `unpinned`: no certificate check;
  - `random_ids`: `stable_id` adds randomness;
  - `accepted_is_success`: an HTTP effect counts as succeeded once delivered;
  - `unchecked_features`: unadvertised operations are sent anyway.

## Result

- **639 tests pass** (26 new). One full run (300 s), the process tests three more times (210 each), and Bosun's suite once against this gateway.
- **New tests** (26):
  - `tests/test_sdk_units.py` (12, no gateway): stable IDs; required IDs before anything is sent; success needing the service's word; identity files; the signed message; a reply to another request counting as lost; an intent without an outcome looking uncertain; a failed connection being `NotSent`.
  - `tests/process/test_sdk.py` (14, the real gateway over TLS):
    - typed reads and refusals;
    - repeats by ID;
    - a lost reply naming its ID and resuming with one effect;
    - a wrong certificate getting nothing, not even the invitation code;
    - an unadvertised feature refused locally;
    - the lab client and the SDK signing alike;
    - the filer filing once and mailing once;
    - the filer killed while the filing was handed over, and while the approved mail was, each rerun to completion with one filing and one mail;
    - a refused filing not treated as success.

  Outcomes are checked in the expense API's own log and the receiver's log.
- **The existing remote tests** (invitations, remote sessions, TLS, devices, pairing, concurrency) pass on the moved clients.
- **Planted bugs: 13, all caught:**
  - the pin unchecked, in connecting and in enrolling;
  - a silent resend after a lost reply;
  - a request that never left reported as lost;
  - IDs optional;
  - success ignoring the service;
  - features unchecked;
  - a reply's ID unchecked;
  - an in-flight effect looked up as accepted;
  - a world-readable identity file, and its mode unchecked on load;
  - the filer ignoring the service's refusal;
  - the filer with fresh IDs.

## Limits

- **Python only.** The protocol is language-neutral; other SDKs would be new work.
- **No protocol frontend yet.** Agent frameworks still call the SDK, not Purser as a tool server (MCP or similar). That's review 65's next step after this one; each SDK method is one wire operation, so it maps onto tools one to one.
- **The person's side isn't covered.** Deciding approvals and managing devices stay in `device/purser_person.py`.
- **Bosun hasn't moved.** It keeps its own client by decision, and stays an independent check of the protocol.
- **`stable_id` is only as stable as the caller's names.** A caller that names a retry differently gets a new ID, and the gateway treats it as a new effect. The SDK can't tell.
