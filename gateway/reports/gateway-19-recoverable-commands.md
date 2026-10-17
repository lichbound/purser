# Gateway step 19 report — recoverable commands

**2026-10-16.** Bosun's first slice (`Orchestrator/`) listed what a client needs to recover after a lost reply without guessing. This step adopts its requests 4 to 10. The rule throughout: **every mutating operation can be found again by its ID, and only by the lineage that made it.**

## What changed

| Request | Now |
|---|---|
| **4. Decision IDs in replies** | `mail.send`, `dispatch.send`, and `http.send` return `"decision"`, and a repeat with the same `idem` returns the same decision. `obj.write` returns its `"decision"` too |
| **5. Lookup by operation ID** | `status.get` takes exactly one of `{"decision"}` or `{"idem"}`. The `idem` form finds the send, mail, HTTP request, or write with that ID in the presented handle's root lineage, then applies step 14's lineage check. Unknown or not yours: `unknown_decision` |
| **6. IDs on issuance** | `handle.derive` and `agent.invite` take `idem`. The same ID from the same grant with the same arguments returns the original handle or invitation; anything else is `replay_mismatch`. The ID and the result commit in the same transaction as the grant |
| **7. A lost invitation code** | `agent.invite_reissue {"invite"}`: a fresh code for a still-pending invitation, for the inviter or anyone above; the old code dies at once. The deadline doesn't move. An invitation replayed by `idem` comes back with `"code": null`, because codes are stored only as hashes |
| **8. Approval requests** | `approval.request` takes `idem`, and a repeat returns the same approval. `approval.status {"approval"}` lets the requester (or anyone above it) see `pending`, `approved`, `declined`, `used`, `voided`, or `expired` |
| **9. Who wrote a version** | `obj.read` returns `"written_by": {"decision", "peer"}`, or `null` for an operator-created version. An approved write names the requester, not the approver. **Only those two fields**: the full attribution names the delegation chain, which a reader needn't learn |
| **10. Features** | `hello` returns `{"peer", "protocol": 1, "features": [...]}` |

## Result

- **520 tests pass** on three consecutive full runs; 22 are new.
- **The protocol change is additive.** Existing replies gained fields, so 43 assertions that compared whole replies were loosened mechanically to check the field they meant.
- **14 planted bugs, all caught:**
  - **Issuance replays:** an issuance ID returning whatever it first returned; a replay ignoring the issuing grant; derive not recording its ID; an invitation replay inventing a code.
  - **Reissue:** on a closed invitation; leaving the old code working; by anyone.
  - **Approval status:** an expired approval shown as pending; `approval.status` answering anyone.
  - **Lookups and attribution:** status-by-ID skipping the lineage check; an approved write credited to the approver; attribution leaking the chain.
  - **The wire:** the send reply dropping its decision; `status.get` taking both forms or neither.
- **Three new vulnerable builds:**
  - **`idem_any_parent`:** the person, sharing the service's root, replays the service's derive ID and receives the service's handle token;
  - **`status_idem_unscoped`:** a sibling looks up another worker's mail by its operation ID;
  - **`approval_status_open`:** a sibling follows another worker's approval.

**Found along the way: a 1-in-64 flake, explained.** One run failed `test_the_cli` with the agent CLI's usage message. Invitation codes came from `secrets.token_urlsafe`, which can start with `-`. When one did, `--code -abc...` was parsed as an option. This is very likely the unexplained single failure recorded in [step 14](gateway-14-status-access.md), since the same test existed then. Codes now start with `pi_`, so they can never look like an option, and a test generates 200 codes to check.

**Also found:** the issuance fingerprint was computed even without an `idem`. A malformed `pins` then crashed instead of being refused as `schema`. The fingerprint is now computed only when there's an ID to bind.

## Limits

- **A replayed invitation can't return its code.** That's by design; the client reissues.
- **Issuance IDs bind to the issuing grant.** A client that changes handles between attempts gets `replay_mismatch`, not the earlier result.
