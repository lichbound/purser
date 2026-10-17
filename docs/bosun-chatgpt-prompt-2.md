# Prompt for ChatGPT: Bosun slice 2

Attach these files from the repository:

- `AGENTS.md`
- `gateway/protocol.md`
- everything under `Orchestrator/` (your slice 1)
- `gateway/reports/gateway-15-object-views.md`, `gateway-16-write-ids.md`, `gateway-17-requester-pools.md`, `gateway-18-http-outcome.md`
- `gateway/device/purser_person.py` (the person's device helper, for the approval test)

Then paste everything below the line.

---

This is the follow-up to your Bosun slice 1 in `Orchestrator/`. Claude reviewed it against the real gateway. The verdict: a good slice that kept to the untrusted-client direction, with three things to fix and one thing to build. Claude is adding a set of Purser operations at the same time; their exact shapes are below. Keep working only in `Orchestrator/`.

## What the review found

1. **Worker identities are separate in name only.** `Workflow` holds all five clients, and so all five private session keys. Purser sees five peers, but compromising the coordinator compromises every worker.
2. **Approvals can't work against real Purser as you set it up.** A real approval needs a delegating *person* above the requester (D18). Your coordinator's parent comes from the operator (`issue_root`), with no person in the chain. So `approval.request` succeeds and nothing can ever approve it. The fake's fixture approval hides this.
3. **The feature flags are hand-set, and the real-gateway test runs only the baseline.** Purser now has object views, write IDs, and requester pools (gateway steps 15 to 17). Claude ran your real-gateway test with `Features(object_views=True, write_idem=True, requester_budget=True)` and it passes. Without views, the baseline can't stop a worker reading another version of its input.

## What to do

### 1. Ask the gateway what it supports

`hello` now returns `{"peer", "protocol": 1, "features": [...]}`. Build `Features` from that list and stop hand-setting it. Map:

| `features` entry | Your flag |
|---|---|
| `object_views` | `object_views` |
| `write_idem` | `write_idem` |
| `requester_pools` | `requester_budget` |

The new entries in the next section have their own names; add flags for them. A gateway that doesn't list a feature doesn't have it. Keep refusing locally, as you do now.

### 2. Use the recoverable-command operations

These are landing in Purser now (gateway step 19). Shapes:

- **Decision IDs in replies:**
  - `mail.send`, `dispatch.send`, and `http.send` results gain `"decision"`, and a repeat with the same `idem` returns the same decision.
  - `obj.write` results gain `"decision"` as well.
  - Feature `send_decision`.
- **`status.get` by operation ID:** takes exactly one of `{"decision": id}` or `{"idem": key}`. The `idem` form finds the operation with that ID in the presented handle's root lineage: a send, mail, HTTP request, or write. The same lineage rule applies as for `decision`, and an unknown ID is `unknown_decision`. Feature `status_by_idem`.
- **Operation IDs on issuance:** `handle.derive` and `agent.invite` take an optional `"idem"`.
  - Same ID and same arguments: the original result.
    - For derive, the same handle.
    - For invite, the same `invite`, `peer`, `expires_in`, and `certificate_sha256`, but **`"code": null`**, because codes are stored only as hashes. Use reissue (next bullet) to get a fresh code.
  - Same ID, different arguments: `conflict`/`replay_mismatch`.
  - Feature `command_idem`.
- **`agent.invite_reissue {"invite"}`:** a new code for a still-pending invitation, for the inviting handle or one above it. The old code stops working at once. It works only while the invitation is pending, so it can never replace an enrolled agent. It returns the same shape as `agent.invite`. Feature `invite_reissue`.
- **Approval requests and their state:**
  - `approval.request` takes an optional `"idem"`, and a repeat returns the same approval.
  - `approval.status {"approval"}` is for the requester (its handle or one above it). It returns `{"approval", "op", "status", "fingerprint", "expires_in"}`. `status` is `pending`, `approved`, `declined`, `used`, `voided`, or `expired`.
  - Feature `approval_status`.
- **Who wrote a version:** `obj.read` results gain `"written_by": {"decision", "peer"}`, or `null` for a version the operator created. Feature `read_attribution`.

Use them:

- every derive, invite, write, and approval request carries your stable command ID as `idem`;
- after a lost reply, recover by replay or by `status.get {"idem"}`;
- check a worker's result with `written_by.peer` as well as the digest.

Your "pause on ambiguous baseline mutation" path stays for gateways without these features.

### 3. Approvals that a person can actually make

Add a real-gateway test where a person holds the source authority. The pieces:

- **Register a person** (`human.register` with an Ed25519 key in the test).
- **Issue the person a root** with `derive`, `read`, `write`, and `send`.
- **The person derives the coordinator's parent** (`handle.derive ... "for": "coordinator"`). Make the person a local peer through the control channel, or a remote session.
- **The sender asks to mail a recipient outside the grant.** The test then plays the person's device: `approval.show`, sign `approval_message(...)` as described in `protocol.md`, `approval.decide`.
- **Bosun picks up the decision** through `approval.status` and delivers once.

Assert the receiver log shows one delivery, and that a second approval for the same sender is refused for budget (D23). The coordinator never signs anything for the person.

### 4. Worker keys live with workers

Build the smallest real worker transport. Each worker is a separate process with its own state directory. It enrolls through an invitation (`WireClient.enroll`), so its key never leaves it.

- **The coordinator** invites a worker, using an `idem`. It passes the code and the certificate pin to the worker's process at launch, as an environment variable or a file, never on the command line. It then records only the worker's peer name.
- **Work assignment** needs no new Purser operation. The coordinator derives the worker's narrow handles for the worker's peer name, and hands the handle tokens to the worker over a local pipe or file. A handle is useless without the worker's key, because Purser binds it to the peer.
- **The worker** reads, computes, and writes with its own client, then reports `{object, version, digest}` on its pipe. The coordinator checks the result as it does now, plus `written_by.peer`.
- **The coordinator process holds no worker keys.** Add a test that inspects the coordinator's memory-reachable state, its ledger, and its runtime directory for each worker's private key bytes and finds none.

Keep it local (subprocesses on one machine). Cross-machine launch is a later step, and should reuse this transport.

## Constraints (unchanged)

- Work only in `Orchestrator/`, using the standard library plus `cryptography`.
- No `gateway/` imports, and never read Purser's database.
- Every new protection gets a test that fails with the protection switched off.
- Run the unmodified tests first before planting bugs, and run the full suite three times.
- If a shape above doesn't match the real gateway when you test, say so in "Requests to Purser". Don't work around it.

## Hand back

1. Every changed or new file under `Orchestrator/`.
2. The updated validation report: tests, planted bugs, and the three real-gateway runs (baseline, all features, person approval).
3. Any remaining "Requests to Purser".
