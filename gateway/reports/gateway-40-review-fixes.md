# Gateway step 40: review fixes (W01)

2026-10-22. Resolves the code findings of the
[2026-10-21 Claude review](review-34-39-claude-2026-10-21.md) of steps 34–39 and
records Matt's answers to its decision findings. No schema migration, no new wire
operation, no Bosun change. No live service, private file, credential or setting
was touched.

## Decisions (Matt, 2026-10-22)

- **F1 → [D28-C2](../../docs/decisions.md#d28-c2).** No operator bootstrap grant after
  cutover. The person signs their own root and admits clients by zero-operation
  invitation. This is already implemented (steps 36 and 39). Only the record changes.
- **F4 → [D30-C2](../../docs/decisions.md#d30-c2).** Two or more named accounts
  matching a request are ambiguous: deny, never fall back to a service account.
- **F2 → per-person policy.** Matt chose a policy over documenting the gap alone.
  The design is proposed [below](#f2-per-person-policy) for his decision; it is not
  built. SPEC §8 records the current limit meanwhile.

## What changed

**F3: the root display shows effective writes.** `display.root_request` prints
`writes` as the set the grant may actually change: `[]` without `write`, otherwise
the listed (or all) objects minus pins. A bare `null` no longer appears. The
fingerprint is unchanged (it covers the normalized scope). Pending requests keep
the display stored when they were made, so no signature in flight is invalidated.
Control: `root_raw_writes`.

**F4: ambiguous named accounts deny.** `Registry.resolve` refuses when more than
one named account matches the kind and origin. An explicit `account` still works.
Control: `account_ambiguous_fallthrough`.

**F5: health under the lock.** `Service.check_health` takes a decrypted snapshot
through the new `Broker.mail_health_config` inside the broker lock. It no longer
builds a receiver or calls `protect` outside it. Network checks still run
unlocked. Any exception from one account's check is recorded as that account's
failure (class name only), and the other accounts are still checked. Previously
anything but `Locked` ended the background loop silently. Controls (service):
`health_unlocked_config`, `health_uncaught_errors`.

**F6: a changed startup mail file is reported, never applied.** At startup,
`SmtpReceiver.protect` compares the file's username/password with the stored
`mail:legacy` version (decrypted inside the gateway). The broker compares the
file's public settings with the stored `service/legacy-mail` config. A difference
(`credential`, `config`), or a file given for a retired account (`retired`),
appears in `status.legacy_mail_ignored` and in one journal entry,
`account.legacy-config-ignored`. The entry names the parts that differ, never the
values. The stored, audited account stays in force. Rotation remains
`purser-admin account rotate service/legacy-mail`, or an owner import. Control:
`legacy_config_silent`.

**F7: fewer prior-authority lookups.** `AccessSession.bind` looks up an unseen ID
under the **initial** handle only. Mutations made under adopted handles are always
bound locally before the wire, so those handles can hold no unrecorded work.
The lookup is skipped when `handle.describe` shows the initial handle has no
`write`/`send`/`http`, as for a zero-operation invitation. An unreadable
handle is still looked up; it is never assumed empty. Each skipped lookup is one
fewer journaled `unknown_decision` denial per new operation. Control:
`access_lookup_every_handle`. The existing `access_skip_prior_lookup` control and
its process test (an older frontend's root, found after adoption) still apply.

**F8: minor items.**

- The mail effect time is one constant, `smtp.MAIL_EFFECT_SECONDS`
  (2 × `DEFAULT_TIMEOUT`), used by the broker server and service. It was literal
  60s in two places.
- The unreachable Windows `msvcrt` lock branch is removed. Native Windows is
  documented as unsupported for access state, as it already was for identity files.
- **Review correction:** the review's third F8 bullet was wrong. The gateway
  service also takes hidden `--vulns` test controls, so the person helper is
  consistent with it. No change.

## Result

- Full gateway suite: **1037 passed** in 451.12 s (1,019 before, plus 18 new tests).
- Process suite, **three consecutive times**: **314 passed** (313.85 s, 322.54 s, 326.24 s).
- Bosun against this gateway, disposable file profile: **339 passed** (524.50 s).
- **13 of 13 planted bugs caught** after a clean 168-test baseline (the five changed
  unit files plus `tests/process/test_client_onboarding.py`). Each was one edit on a
  risky line, run with `-x`, then restored byte for byte:
  - display: ignores pins, shows raw `writes`, ignores a missing `write`;
  - accounts: ambiguity threshold;
  - legacy mail: credential compare, retired report, config compare, journal entry;
  - health: unlocked decrypt, uncaught error;
  - client access: every-handle lookup, initial handle never consulted, unknown
    handle assumed empty.

New tests: `test_root_requests.py`, `test_accounts.py`, `test_smtp_locker.py`,
`test_client_access.py` and the new `test_service_health.py`. Each protection runs
on the real build and on its named control.

## Limits

- F6 detects a difference at startup only. Editing the file while the service
  runs does nothing until the next start, which then reports it.
- F7 still costs at most one `unknown_decision` denial per new operation for a
  client whose initial handle could act (a stateless-frontend upgrade). A
  journal-free lookup would need a gateway contract.
- F2 remains open: see below.

## F2: per-person policy

**Problem.** Signed-root caps bound operations, lifetime and budget. Objects have
no owner, and objects, recipients and endpoints are checked only for syntax. Any
enrolled person can sign a root over any document, and any recipient or endpoint.

**Option A: a per-person envelope in the service caps (recommended first).**
`root_request_caps` gains an optional `people` map:

```json
"people": {"matt": {"objects": "*", "recipients": "*", "endpoints": "*"},
           "bob":  {"objects": ["obj-team-notes"], "recipients": ["@example.com"],
                    "endpoints": ["GET https://api.example.com/v1/"]}}
```

- Exact object IDs or `"*"`.
- Recipient addresses, or `@domain` for a whole domain.
- Endpoints under the existing method/path prefix rules.
- When `people` is present, an unlisted person may request nothing
  (`root_cap_exceeded`).
- The envelope is checked at request and again at signature, like the caps.

It's the same shape as service-account policy (D30): operator-set, CLI/config only
and audited. It fits D4 (operators act within the owner's envelope) because the
owner, Matt, sets it. With `people` absent, behavior is unchanged and `status`
says per-person scope is off. Cost: one step, no migration (caps live in
`service.json`).

**Option B: object ownership.** Every object gets an owner when it's created.
Existing objects get an owner chosen by Matt at migration. A person may grant only
objects they own, or that an owner has shared by signed action. This is the
stronger model, but it needs a migration, a share operation and signed sharing.
It also doesn't cover recipients or endpoints, so Option A would still be needed
for those.

**Recommendation.** Option A now, before any second person is enrolled on the
live service; Option B only if documents gain multiple human owners.
**Questions for Matt:** should `people` be required to enable signed mode, or
optional? Is `@domain` matching acceptable for recipients?
