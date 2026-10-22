# Gateway step 39: explicit client onboarding

2026-10-21. Implements W03 from the shared status register using D28/D29's
existing signed-root and MCP contracts. No new gateway operation, schema migration
or person-signing rule. No live service, credential/identity file, real device,
system setting or installed MCP configuration was inspected or changed.

## What changed

The MCP CLI adds `request_access`, `access_status` and `adopt_access`: eleven
tools. A request has an exact finite scope, a content-derived ID and no authority
until the person signs. Status is read-only and never selects a grant. Adoption
fetches current status, checks the task/requester/person and active approval, and
persists the handle before using it. Public replies contain metadata, never
handles, session keys or credentials. Existing raw SDK methods and the eight-tool
in-memory facade remain compatible; durable onboarding is explicit in embeddings.

`purser_client.AccessSession` owns private task JSON and an exclusive sibling
kernel lock. Writes use a synced temporary file, atomic replacement and POSIX
directory sync. Newer/invalid/foreign state, public files and symlinks are refused.
A failed write disables that session until restart. The state binds gateway pin,
peer, session-key digest and task; it preserves initial/adopted handles, request
intents and every mutation's original authority. A lost request reply repeats the
same caller ID, never a fresh request. The SDK never invents an operation ID.

Every MCP mutation binds its ID before the wire. After adoption of a fresh root,
existing effects, writes, pending effect approvals and status lookups keep their
old context. Revocation never falls back or renews, and a held effect keeps its
gateway decision ID and reservation. Recorded older frontend effects are looked
up under prior authority before an unseen ID can bind to a fresh root. A known
refusal can be deliberately retried with a fresh `repeat`; uncertain/lost work
must retain its original ID.

The standalone person helper adds `request-root` for an exact self-request and
`invite-client` to select a live derive root and invite a client with zero
operations/objects/recipients/endpoints/accounts/writes/pins. Existing signed
sessions and invitation checks apply. This provides admission without reopening
operator root issuance or adding a bootstrap exception. The client's own session
key is still made by the existing enrollment exchange, never by the inviter.

## Migration and saved state

Gateway schema remains **6**, wire protocol **1**, Bosun unchanged. Released
migrations 1–6 and historical fixtures are unchanged. New private access JSON
declares schema **1**; there is no earlier access-file schema to migrate. An absent
file is a first task state, not evidence that older work is absent. Preserve task
state and its lock file with the identity; never delete them to retry held work.
Existing identity files are not rewritten by the MCP server.

## Result

- Full gateway suite: **1019 passed in 591.04s (0:09:51)**.
- Process suite, **three consecutive times**: **314 passed in 394.92s (0:06:34)**;
  **314 passed in 390.32s (0:06:30)**; **314 passed in 353.48s (0:05:53)**.
- Bosun against the current gateway using its disposable file profile:
  **339 passed in 556.75s (0:09:16)**.
- Code/test SHA-256 fingerprints stayed unchanged across all final runs. No live
  state, native passkey or security setting was used.
- Audited **16 files**, **203 local Markdown links/anchors**, LF/table/diff checks,
  unique test basenames, SDK isolation and unchanged released migrations,
  decisions and Bosun source. Prior reports retain their original evidence.

Runs used `python3 -m pytest -q -rf -p no:cacheprovider`, separate `/tmp` base
directories and the Bosun test-only `bosun_file_profile` plugin. Ignored evidence
under `gateway/.runtime/`: `mutate39.py`, `step39-mutation-results.json`,
`step39-mutant-*.log`, `verify39.py`, `step39-source-hashes.json`,
`step39-results.json`, `step39-full.log`, `step39-process-1.log` through
`step39-process-3.log`, `step39-bosun.log` and `audit39.py`.

Before final runs, a clean affected-file baseline passed **117 tests**. The
mutation runner then passed a clean **55-test** target baseline and caught all
**16 planted bugs**, restoring exact original bytes each time. Its invitation
mutation initially hit an assertion in fixture setup; it was not counted as a
failed test. The final pass used a direct CLI test-body assertion and reran the
clean baseline and all sixteen mutations successfully.

Planted lines covered identity binding, next-schema refusal, exclusive locking,
private state, atomic replacement, private output, observation without adoption,
inactive/foreign-task adoption, original mutation binding, durable binding,
older-effect lookup, persistence before adoption, binding before the wire,
approval-context forwarding and zero-operation invitations.

Process tests observe the synthetic provider's request log and SQLite
decisions/pools, independently of MCP/gateway replies. They cover an actual
SIGKILL/restart, no work before the signature/adoption, stable request IDs,
original-root effect replay, revoked-root refusal without fallback, older
completed frontend work, task isolation and an uncertain effect that remains held
after restart and adoption. Unit tests check read-only status bytes, pending/
declined/expired/inactive refusal, lost request/collection replies, disk failure
before any wire effect, file modes/symlinks, key/pin/task binding and approval
handle continuity.

### Named vulnerable controls

All are test-only. Client controls live in `purser_client.access.VULNERABILITIES`;
the device helper owns the final invitation control. Existing SDK/MCP controls
remain separate and unchanged.

| Protection | Control |
|---|---|
| Observation does not adopt | `access_status_adopts` |
| Adoption needs a currently active grant | `access_adopt_inactive` |
| State stays with its identity/gateway/task | `access_unbound_state` |
| Existing mutations retain authority | `access_rebind_operations` |
| Bindings persist before the wire | `access_volatile_operations` |
| One writer owns task state | `access_unlocked_state` |
| State is private | `access_public_state` |
| Unsupported schemas are refused | `access_newer_state` |
| Only this task's requests can be adopted | `access_unrequested_adoption` |
| A failed save leaves prior state intact | `access_nonatomic_state` |
| Recorded earlier effects stay under prior authority | `access_skip_prior_lookup` |
| Access metadata contains no handle | `access_handles_in_output` |
| Admission invitation has zero operations | `client_invite_authority` |

## Limits

- The verified runtime is WSL/POSIX with software passkeys and synthetic providers.
  No native Windows state-locking or PC/iPhone passkey hardware demonstration was
  performed. Device/OS hardware checks remain W02.
- Initial one-use enrollment is unchanged. Lost enrollment replies and the whole
  provisioning/upload workflow remain X02; no claim of automatic recovery of an
  unpersisted enrollment key is added. Use a fresh identity path; never overwrite
  an existing task's identity to retry.
- Prior-effect lookup protects known gateway records, not missing local intent
  from stateless clients or deleted state. Stop older clients and inspect pending
  work before moving them. The local records are private trusted client state,
  not a new gateway authorization boundary against arbitrary agent code.
- State/history grows with the task; there is no pruning, export, backup or
  operator repair workflow. File sync is tested by injected failures; power was
  not cut. Keep the lock inode; removing it can defeat exclusive ownership.
- A raw SDK caller must use `bind` and the returned handle explicitly. This is
  automatic only in the MCP CLI/access-enabled facade. There is no interception
  of arbitrary SDK calls, no implicit renewal and no unattended signing.
- No OAuth, credential-management tool, document upload, operator privilege,
  Bosun setup/renewal integration, packaged setup UI or live cutover is added.

## Requests and next work

Claude review now includes step 39 (W01). Hardware checks and deliberate rollout
remain W02/W06. Bosun can adopt the client pattern in W05/X01, preserving its
existing run/effect IDs and reservation rules. X02 remains open as described
above. No new authority-policy decision is needed or recorded by this step.

## Files

This step changes/adds **16 files**, committed with explicit paths:

- `README.md`
- `SPEC.md`
- `STATUS.md`
- `gateway/README.md`
- `gateway/protocol.md`
- `gateway/device/README.md`
- `gateway/device/purser_person.py`
- `gateway/sdk/README.md`
- `gateway/sdk/purser_client/__init__.py`
- `gateway/sdk/purser_client/access.py` (new)
- `gateway/sdk/purser_mcp/README.md`
- `gateway/sdk/purser_mcp/server.py`
- `gateway/tests/test_client_access.py` (new)
- `gateway/tests/process/test_client_onboarding.py` (new)
- `gateway/tests/process/test_mcp.py`
- `gateway/reports/gateway-39-client-onboarding.md` (new)

Ignored scripts/logs/fingerprints under `gateway/.runtime/` are not committed.
User-owned `.mcp.json` and `.obsidian/workspace.json` remain excluded.
