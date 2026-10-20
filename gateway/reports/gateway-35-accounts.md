# Gateway step 35: account registry (D30)

2026-10-20. Accounts now bind provider credentials to an owner and to the authority
that may use them. This follows step 34 (`8e1befe`) as a separate commit. No live
service, real credential or private identity was opened or changed.

## What changed

`accounts.py` holds account records and scope checks; the broker enforces them
inside its existing lock and commit path. A person account requires a grant
rooted in its owner and an explicit account name in that grant. A service account
requires its current people, operation and endpoint policy. Its pool is reserved
and settled in the same transaction as every other charged pool; it is shared
across people, delegations, retries and restarts. Policy is checked again after
connection setup and on reconciliation resends. Reducing a pool limit preserves
spent and held counts; it never resets a budget.

Grants gain `accounts`. Omitting it in a child/invitation inherits; an explicit
empty list narrows it away. Invites capture their account scope and check current
policy again at redemption. Unknown and unauthorized accounts both deny with
`out_of_scope`. No account-management operation exists on the agent wire.

HTTP and mail take an optional account string. Without one, a single matching
named account wins, otherwise one eligible service account. Ambiguity denies.
Retries keep their previously selected account. Decisions, effect views, approval
fingerprints and the exact signed display bind the account. A reconciliation
never switches to a different credential account as a fallback.

The operator's `account add|list|rotate|revoke|policy|import-mail` operations are
exposed through `purser-admin` and its owner-only socket. Person-account changes
are recorded with owner, actor `operator`, and `interim: true`; they are not
presented as person signatures. Account configuration is immutable after creation;
rotation changes authentication material and optional HTTP idempotency settings.
Mail authentication is an encrypted username/password pair, separate from public
server/from/evidence metadata. The service reads import files itself and leaves
them for Matt to delete. Imported accounts survive source-file deletion/restart.

`view.accounts` and the Accounts pane expose owner, kind, policy, pool, credential
version/status and health, without authentication material. Account writes remain
CLI-only. Health is keyed by account, including separate results for accounts at
the same origin. The browser check found JavaScript rounding the maximum SQLite
pool: pane GET JSON now represents integers outside its exact range as decimal
strings, including in journal entries; the operator socket retains integers.

## Migrations and compatibility

Migration **4** appends account records, grant scopes, effect-account associations
and per-exchange credential-use metadata. Released migrations 1–3 are unchanged.
Existing grants, statuses, operation fingerprints, journal IDs and pool counts
are preserved. Legacy HTTP credentials become service accounts named
`service/legacy-http-<20 hex SHA256(origin)>`, with everyone/the origin's endpoints
as policy. Idempotency settings move to the account used by effects.

Matt explicitly approved two compatibility choices on 2026-10-20:

- Legacy accounts get pool limit **9223372036854775807**, adjustable by the
  operator. New service accounts require an explicit finite budget.
- Existing `--smtp-config` remains `service/legacy-mail` until matching
  owner-named import. That import retires the legacy policy and credential;
  subsequent use requires grants naming the new person's account.

A fixture made with step 34's own archived code adds a completed and a held HTTP
request to step 33's saved state. Their original IDs, fingerprints, responses and
reservations survive migration. Repeating either makes no request; reconciliation
uses the held request's original key and account, observed at a loopback provider.
Its `locker.kek` is a **public synthetic test key**, explicitly marked in provenance.
The saved steps 24, 27, 32 and 33 are also tested after migration 4.

Mail authentication from step 34 upgrades from password-only to a pair. An account
auth-schema marker retries this conversion after a locked upgrade once the key
returns; it does not revive revoked credentials. Legacy HTTP replies retain their
pre-account replay fingerprint only when account selection was omitted and the
old request matches. New fingerprints always include the resolved account.

## Result

**825 gateway tests passed** (418.02 s), followed by **281 process tests three
consecutive times** (306.58, 292.60, 284.56 s), then **339 Bosun tests**
(548.14 s). Code/test source hashes were unchanged throughout that sequence.
No Bosun implementation was edited; its disposable service fixture used the
explicit file profile from step 34. The source/fixture audit verified released
migrations 1–3, saved-state hashes, original schema versions and unique test names.

Before the final planted-bug pass, the clean targeted baseline passed **82** tests. **Twenty-two
planted bugs were caught**, one at a time, with the relevant file and `-x`: owner,
named scope, narrowing, people/operation/endpoint policy, shared pool, omitted
budget, final policy recheck, approval account binding, resolution order, replay
binding, old replay identity, account window, intermediate retry redaction, locked
mail conversion, public authentication metadata, interim marking, pane mutation,
browser integer precision, legacy transport setup hooks and mail-summary compatibility. Original source bytes
were restored every time. The full regression pass also identified an HTTP
deadline fixture needing synthetic accounts and legacy SMTP settings/hooks that
had been bypassed by receiver recreation. The exact legacy transport is retained
only when its public configuration and credential binding match; person account
receivers remain separate. The deadline/authority regression group then passed 77.
Bosun's integration run also caught an extra nested account field in mail evidence:
its existing recovery compares the content summary exactly. That shape is preserved;
the decision's separate account, signed approval summary and fingerprint still bind
the resolved account. No Bosun implementation change was needed.

Independent process tests cover CLI creation/policy/rotation/revocation/import,
pinned SDK and MCP calls with and without account selection, wire narrowing,
unknown-account denials, restart durability, shared budgets across people, readonly
pane behavior, per-account health and source-file deletion. Providers' logs and
SQLite observations establish effects and accounting. A browser check verified
the rendered Accounts tab and exact maximum budget with synthetic data only.

### Retry redaction finding

An intermediate retry can be the first request the provider receives. If its reply
is lost and the credential rotates again, the cached answer may echo that middle
version. Redacting only the original and current keys is insufficient. Purser
records every credential version before each transmission and redacts all of
them. Migration 4 conservatively associates retained versions with older known
exchanges. Tests exercise three versions with two lost replies and one physical
provider effect; the planted missing-version bug leaks and is caught.

## Limits

- Person account management remains interim operator work until D28 phase 4.
- Old pending approvals without account binding need a fresh approval; they are
  not silently reinterpreted as signatures over a newly selected account.
- Pre-Locker uncertain HTTP exchanges without reliable credential-version
  metadata remain held; an unknown old key could be echoed by a cached response.
- Accounts apply to real HTTP/SMTP providers. The lab's synthetic mail receiver
  has no provider account. Public HTTP without a configured account is denied by
  D30's resolution rule; credentialless HTTP accounts are not implemented.
- Credentials/versions remain in encrypted storage; automatic retirement and
  bounded retention are not implemented. Plaintext backups from before Locker
  still require operator handling as described in step 34.
- TPM recovery, trusted display/time, person-signed roots, OAuth and new providers
  are outside this step. The live service has not been migrated.

## Open choices for Matt

- Field names: grant `accounts` is a list of `owner/label`; child/invite omission
  inherits and `[]` narrows. Owners use the peer-name grammar; labels allow ASCII
  letters/digits, dot, underscore and hyphen, up to 80 characters.
- Wire `account` is an optional string on HTTP/mail and their approval arguments;
  `hello.features` advertises `accounts`, while wire protocol remains 1. SDK calls
  explicitly selecting accounts require that feature. Storage schema stays in
  operator status, not the agent compatibility contract.
- Mail binds by the same grant account name; fixed sender/server/evidence metadata
  come from import, recipients/attachments still from grants. New mail accounts
  require an evidence mailbox; legacy SMTP can retain its older configuration.
- Account eligibility must hold for the approval requester as well; existing
  recipient/HTTP-endpoint approval widening never bypasses ownership, named
  account scope or service policy.
- Fingerprints and signed display name the resolved account. Explicit and omitted
  SDK selection can replay the same resolved effect with the same operation ID.
  MCP IDs continue to hash exact tool arguments, including optional account.
- Multiple matching named accounts require explicit selection unless the service
  fallback is unambiguous. An unusable single named account never falls through.
- Kinds are `http` plus `config.origin`, or `mail` plus server/from/evidence config.
  Policies use grant operation names `http` and `send`; mail has no HTTP endpoints.
  Idempotency/window belong to HTTP accounts; rotation may update both.
- Matching owner import retires legacy SMTP by host, port and sender address.
  New owner-bound roots/invites replace old unnamed grants; existing grants are
  never rewritten to add account authority.
- TPM naming/scope remain step 34's resolved absolute WSL path hash and Windows
  current-user key. Backend changes and relocation need an explicit future rewrap.

## Requests

D28 phase 4 person-signed root/account actions and a compatibility policy for future
protocol versions; explicit TPM backup/rewrap/recovery; credentialless HTTP account
support if needed; OAuth refresh and additional credential kinds only as separately
decided work. Bosun can use the existing `hello.protocol` and feature contract;
database schema versions describe storage, not client protocol compatibility.
