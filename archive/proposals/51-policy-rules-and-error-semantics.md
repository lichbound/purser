# 51. Policy rules, trusted facts, and evaluation errors

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Conservative protected-rule principles adopted; no general Cedar or other policy engine is selected.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Clarifies what an owner-signed rule may do within [note 18](18-policy-evaluation-contract.md), issuance in [note 33](33-authority-state-and-freshness.md), and finite recurrence in [note 45](45-recurring-work-and-renewal.md). No policy language or engine has been chosen.

The recommendation is a bounded rule vocabulary with protected inputs, explicit issuance/effect templates, and denial of an attempt whose required evaluation cannot be established. A valid signature proves the approved policy bytes; it does not prove that every input is truthful or that an engine's error behavior matches this design.

## A rule does not replace an invariant

The accepted never-list and owner-only boundary remain outside discretionary owner/operator rules. A signed policy cannot make an agent a human confirmer, let an operator approve reserved deletion, or permit inheritance of more than a parent holds.

Validate candidate policy before activation against the platform vocabulary, schema, and invariant constraints. Reject unsupported or invalid policy rather than activating it permissively. This is a proposed requirement, not a guarantee supplied by any general policy engine.

The declaration can define permitted resource/effect envelopes. The runtime issuer selects only the fixed authorized template under its known conditions. An agent may trigger evaluation or propose a change, but cannot supply the new scope, lifetime, or approval power as trusted facts.

## Inputs have different authority

| Input | Proposed source/treatment |
|---|---|
| Owner/operator/user roles and envelopes | Protected current authority records |
| Running program and task context | Trusted launch/channel binding, not a payload name |
| Selected object/version/root | Trusted resource resolution and current scope conditions |
| Time, session, revocation, pools, issuance history | Their protected current managers and named evidence |
| Human selection/confirmation/consent | Protected event receipt with exact binding and current validity |
| Service recipient/amount interpretation | Named trusted semantic enforcer under its supported vocabulary |
| App claim that data is cache or an update is reversible | Untrusted declaration/input requiring the defined mechanical contract; not proof of semantic safety |
| Agent opinion that an action is safe or a request should pass | Advice only; not authority or a substitute for a required check |

A predicate can be deterministic and still rely on a false input. Matching the string "approved" from an assistant would not establish human approval. Conversely, an agent selecting an eligible action inside a fixed prior envelope is ordinary use of existing authority; it need not be treated as the agent deciding policy.

Independent agent ratification remains the accepted optional policy case for reversible changes. It has its own actual chain/provenance checks and cannot ratify its own chain. It does not become permission to approve requests or choose a new grant template.

## Rule issuance needs a stable outer basis

Per-run expiry and per-transition cardinality are insufficient if the same autonomous mission can repeatedly obtain fresh instances with rolling deadlines. Bind applicable issuance to the original authorized task/schedule period and stable policy pools.

A new lease ID, app reinstall, ratification receipt, or worker label cannot, by itself, restart that mission's authorization period. Any independent post-ratification grant must use its explicitly preauthorized basis, fixed finite bounds, and applicable issuance/aggregate rules. Do not rewrite the old grant.

A genuinely new human-authorized install/task can establish new finite authority under policy. A recurring trusted issuance rule can generate runs only within its declared outer period. The machine's long-lived declaration need not expire, but a short grant must not hide indefinite data access through repeated triggers. A deliberately continuing-service exception remains open in note 45.

## A policy engine is an ingredient

Cedar provides useful prior art for default denial and forbid-overrides-permit evaluation. Its documented algorithm skips policies that evaluate with an error and includes errors in diagnostics; an application can apply stricter handling. See [Cedar authorization semantics](https://docs.cedarpolicy.com/auth/authorization.html).

For this project, an engine decision of Allow is only one input to the full gate. If evaluation for this attempt has an unresolved error that could affect its authorization, do not return the evaluator's `ALLOW`. Record the fault and deny/pause the affected operation without treating the grant as permanently revoked.

Consider a permit that succeeds and a protective forbid whose required data is missing. Under skip-on-error semantics, the forbid may contribute no denial. The Fourth OS integration must not treat that as proof that its guard passed. Reject malformed/missing required request data before evaluation and inspect evaluation diagnostics afterward.

This is a design requirement for integration, not a finding that Cedar is universally unsuitable. Its documented semantics intentionally let applications choose their response. No Cedar deployment or experiment exists in this project.

Cedar's validation documentation makes its assurances conditional on requests/entity data satisfying the schema and explains that validation prevents most, not all, runtime errors. Its security documentation also states that authentication is outside the policy engine. These distinctions match the need for a protected normalizer and identity source. See [policy validation](https://docs.cedarpolicy.com/policies/validation.html) and [security responsibilities](https://docs.cedarpolicy.com/other/security.html).

Schema validation is useful but cannot prove that the policy is the one the owner intended, that currentness evidence is fresh, or that a service executed the permitted effect. Those remain separate obligations.

## Error scope and repair

Denial should identify the affected rule/data condition and permitted repair workflow. Unrelated work can continue when its complete current checks pass. An inability to determine which guard applies cannot be handled by declaring the failed guard irrelevant.

Fresh authentication cannot repair missing policy data, uncertain time, an invalid schema, or an unsupported service vocabulary. The authorized maintainer may correct the underlying problem; authority changes retain their normal approval boundary.

Reject an invalid new policy candidate while retaining the valid current state where continuity is established. Do not roll back to an old permissive authority snapshot after a runtime fault. Existing revocations, consumed pools, and uncertain attempts remain protected.

The engine also does not reserve budget, publish a file, or atomically order a send with revocation merely by returning Allow. The actual effect gate consumes the defined current result under [notes 19](19-capabilities-and-service-commits.md) and [40](40-crash-and-consumption-contract.md).

## Paper checks

| Case | Expected result |
|---|---|
| Agent supplies a payload field claiming fresh owner approval | No authority change; use protected evidence only |
| Owner signs a rule allowing operator approval of reserved firmware/history deletion | Reject the forbidden rule/effect under the accepted invariant boundary |
| Rule attempts to issue a new grant beyond its task's outer end | Deny issuance; new instance identity is insufficient |
| Valid permit plus errored protective condition | No `ALLOW` until the required checks are established |
| Valid policy but malformed/missing required request facts | Reject before effect; schema-valid policy alone is insufficient |
| Another independent operation has complete valid checks | Permit it; one fault need not disable every operation |
| Ordinary in-envelope action triggered by an agent | Apply the fixed rule and current bounds without asking the agent to approve it |

These refine evaluator/error tests and repeated-issuance traces. They are specified outcomes, not policy-engine test results. Choosing a language later requires checking its exact validation, missing-data, combination, and diagnostic semantics against this contract.
