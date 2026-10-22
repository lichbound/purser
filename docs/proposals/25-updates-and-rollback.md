# 25. Update trust and the limits of rollback

> **Suitability review 2026-10-21:** Close fit after narrowing: service upgrades. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Develops G5 in [the threat model](../design/13-threat-model.md), the atomic-base premise, and app updates under held leases. Firmware, boot-chain/security-chip state, keys, and changes to authority retain their owner-only boundary in [note 16](../../archive/proposals/16-authority-matrix.md).

## Name the party supplying the core

The owner chooses a base source, release channel, and update rule. That source supplies executable code for the trusted base. It is therefore a supplier the owner must trust, even if its only policy permission is to propose an update.

An update proposal is not permission to install it. A signed rule may authorize ordinary base updates within its envelope, or require review by the owner or a permitted operator. The source cannot change that envelope or its own trust roots. Operators cannot approve the owner-only changes listed above.

Calling the source an operator does not confine the code after installation. Once a malicious core boots, it may defeat handles, consent, keys, and records. G8 still applies. The useful promise is owner control over which enforcement base is admitted, with a visible supply relationship; it is not that owner approval makes supplied code safe.

### What counts as an ordinary update?

**Proposed precision — 2026-10-03.** The word "base" is insufficient classification. The accepted A7 list includes boot-chain changes. Do not reinterpret that as only a signing-key change or assume that every versioned boot component is ordinary because its files can be restored.

Until the component vocabulary is explicit, treat a boot-path candidate as protected and require exact owner confirmation. My recommended initial profile also puts changes to the trusted enforcement core through owner review, rather than assuming that a normal app-update envelope covers them. The latter is a proposed conservative default; it does not claim that Matt separately accepted a new owner-only category for every userspace package.

| Candidate effect | Proposed update treatment |
|---|---|
| App update within unchanged source/authority contract | Existing bounded rule, lease, and data-compatibility checks can apply |
| Known nonprotected base component | An explicitly defined ordinary-update envelope may apply |
| Boot-path, firmware, or security-chip state | Apply A7 and exact owner confirmation; no operator substitution |
| Trusted authority/resource enforcement code | Recommended initial owner review; retain the supplier/core trust limit |
| Owner/recovery/disk keys, retention, or authority policy | Compose their actual owner-only/request effects |
| Unknown component/effect classification | Stage and request review; do not call it ordinary automatically |

A single owner confirmation can cover an immutable candidate bundle whose protected effects are all displayed and authorized. It cannot approve unspecified future releases from a channel as a reusable group A agent grant. The trusted executor may complete the exact confirmed operation only within its freshness/current-state contract.

This may increase owner attention for OS maintenance. The earlier claim that group A stays rare needs testing against an actual component/update profile. A convenient automatic-update rule cannot silently remove an accepted boundary; changing that boundary would require an explicit design decision.

## Separate artifact authenticity from execution authority

| Question | Evidence needed |
|---|---|
| Who may publish this artifact? | Owner-selected repository and signing trust, including a defined key-rotation policy |
| Is this the expected artifact? | Authenticated manifest, immutable identity, and checked content digest |
| Is the repository view fresh and coherent? | Retained metadata versions, freshness evidence, and consistent dependency metadata |
| May this machine apply it now? | Current owner rule, action classification, live approval if required, storage and migration conditions |
| Is the artifact harmless? | No signature can answer this alone; source trust, review, and testing remain necessary |

Use a reviewed update framework rather than designing a new signature-only download protocol. TUF separates signing roles and checks metadata versions, expiry, and target identity to resist update-distribution attacks. Its targets are opaque files: obtaining the expected trusted file is distinct from deciding how to install or execute it. This is relevant prior art, not an implementation selection. See [TUF specification 1.0.36](https://theupdateframework.github.io/specification/v1.0.36/).

Repository key rotation inside an owner-approved trust scheme must have explicit rules. Replacing the scheme, adding an unrelated publisher, or weakening its thresholds changes authority and requires the owner. A publisher cannot call that change an ordinary app update.

Repository metadata-key rotation is not a waiver for owner, recovery, or disk-key changes. The exact protected key class and preauthorized rotation contract must be identified before the rule applies.

## A proposed update transaction

1. **Fetch into bounded staging storage.** The downloader gets only its named source and staging area. Downloading does not run package hooks with host authority.
2. **Verify the complete candidate.** Bind component digests, dependency set, platform contract, migration needs, and policy-visible changes into the candidate identity. Unknown fields affecting authority are not ignored.
3. **Classify the actual effects.** An app replacement, a user-data migration, a new delegation, and a firmware flash are separate effects even when one package bundles them. Each needs its own authority basis under note 18.
4. **Reserve the way back.** Retain a usable prior base and any required pre-migration data version. Refuse an update advertised as reversible if the necessary reserve or rollback compatibility is absent.
5. **Obtain required approval.** Bind it to this candidate and its consequences, not to a mutable channel name. A signed rule may cover a bounded class of ordinary updates; it cannot excuse a bundled owner-only effect.
6. **Recheck at publication.** Revocation, policy, time, retention, and space may have changed while the candidate waited. Apply through one defined local transaction and retain an attributable outcome.
7. **Boot or restart, then evaluate current authority.** Do not deserialize old live handles or reuse old fresh-authentication tickets. Reacquire rights from current policy, grant dependencies, and durable consumption state.

Trying an update is not a safe malware test unless the trial is confined from real data and external effects. A successful boot is health evidence, not proof that the new core preserves every invariant.

## What a rollback restores

| State | Rollback treatment |
|---|---|
| Base code and its compatible system configuration | Restore an eligible prior version |
| App code and settings | Restore only when data compatibility and the held-lease rules allow it |
| New user data | Never silently revert it to make old code happy |
| Revocations, authority epoch, consumed action budgets, completed requests | Keep current durable state; these are not rewound with the base |
| Audit history | Preserve continuity and record the rollback; do not substitute an old shorter record |
| Data already sent, printed, or disclosed | Cannot be recalled by local rollback |

Atomic code deployment does not make application data migration reversible. OSTree's deployment documentation, for example, explicitly has deployments sharing `/var` and leaves data-format management to services. The design lesson is to specify state compatibility separately from code rollback. See [OSTree deployments](https://ostreedev.github.io/ostree/deployment/).

Before booting an older base, establish that it can enforce the current authority and audit-state formats. If it cannot, reject that fallback or boot a constrained repair environment that cannot exercise ordinary grants. Do not feed a new policy record to old code that silently ignores its restrictions.

A known minimum acceptable base version may prevent automatic fallback below a security floor. Lowering that owner-signed floor is a policy weakening and requires an owner decision. This creates a real availability tradeoff: some failures need recovery rather than a one-reboot return to an unsafe base.

## App updates do not renew authority

The decided rules remain: an update joins the same lease, does not extend it, and a held app can receive updates from the same signed source. The proposal is to bind "same source" to an owner-approved publisher, app identity, release channel, and authority contract.

An update may continue using already valid grants within that identity contract. It cannot add destinations, data domains, background survival, transfer rights, or lifetime because it is signed. A new process also cannot reset a shared quota.

If a service changes its scope vocabulary, the system must establish that existing grants still have the same meaning. An unsupported or widened interpretation pauses affected calls pending an approved migration of the authority contract. Version numbers alone are not proof of semantic compatibility.

A compromised approved publisher can still ship an app that abuses the scope already granted to it. Restricting scope remains useful, but automatic updates inherit this source risk. The permission view should show the source relationship alongside the grant.

## Data migration and recovery

If user data changes during a trial, keep both the pre-update version and the new work, subject to the signed retention contract. A decline must not quietly select one and discard the other. Present the available readers, export routes, and recovery copies.

Migration helpers run with explicit input and output objects. They do not receive the whole user's space merely because the package is an update. An app's claim that migration is one-way is a conservative signal; absence of that claim does not mechanically establish reversibility.

The most credible initial guarantee is: a verified base change can usually return to a compatible prior base while preserving current data and authority state. "A bad change always costs one reboot" is too strong until migrations, format compatibility, and malicious-core failure are addressed.

## Paper tests

Trace a fresh valid update, a stale repository view, a bundled firmware change, a revoked operator approval, a held-app update asking for another destination, an incompatible authority-state downgrade, and a migration that wrote new user data before failure. Check the actual state selected after every failure, not just the update manager's reported status.

Open mechanism choices: repository framework and bootstrap, publisher identity continuity, anti-rollback storage, security-floor recovery, compatibility testing, and what a minimal repair environment is trusted to do.
