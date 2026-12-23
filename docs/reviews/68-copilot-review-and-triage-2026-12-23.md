# 68 Outside review by Copilot, and its triage

**Received 2026-12-23 from Matt, who got it from "copilot fusion".** The model behind it is unknown: the product hid it. The review names no revision, files or line numbers. It quotes 1,667 gateway and 422 Bosun tests, the count for `v0.62.0`, so it was read as a review of `00ca9ad`, before the D36 setup work.

**Triage by Claude (Opus 5.6), 2026-12-23,** against `00ca9ad` and the unmerged branch `d36-setup-access` at `8af9cf5`. It read code and records; no test was run and the live service was not inspected. Claude wrote most of the reviewed steps, so the triage isn't independent. Everything here is a recommendation for Matt, not a decision. The review as received is [at the end](#the-review-as-received).

**It doesn't close W01 or W09.** It reports no finding tied to code, so it isn't the scoped source review W01 needs, and a model's review can't be W09.

## Result

The review reports no new defect. Most of its concerns are already in [STATUS.md](../../STATUS.md) or [SPEC §8](../../SPEC.md#8-known-limits). Its main architecture suggestion, moving the portal out of the broker process, is already W13(c), waiting for Matt. Checking it showed that a separate process alone would protect little, which the record didn't say.

Recommended, in order:

1. **Decide W13(c): move the portal, and confine it** ([below](#the-portal-in-its-own-process)). Do it after the D36 slice 1 VM trial and before slice 2, which adds more to the portal.
2. **Keep W01 before W06.** The review puts the live rollout first and independent review second. The handoff has them the other way round, which is safer: the cutover to signed roots is durable.
3. **Two small gaps to consider,** neither in the register: [held effects show no age](#held-effects), and [the signed text omits what an approval costs](#approval-text).

**Matt's answer, 2026-12-23:** item 1 accepted as recommended ([D33-C6](../decisions.md#d33-c6)). Items 2 and 3 are not answered.

## The claims, checked

| Claim | Finding | Where |
|---|---|---|
| Human security review remains | Correct, tracked | W09 |
| Independent review of steps 52–62 and slices 10–13 remains | Correct, but it is W01, not W09. Steps 63–64 now join it | W01 |
| A GitHub CI run remains | **Out of date.** [Run 1](https://github.com/lichbound/purser/actions/runs/51435635708) passed on `00ca9ad` on 2026-12-23, which meets W13(b) | W13(b) |
| iPhone decline, revocation, renewal and pane checks remain | Correct, tracked | W10 |
| TPM recovery and rewrapping remain | Correct, tracked | W04 |
| Power loss is untested | Correct, recorded | SPEC §8 |
| `broker.py` is large and the portal shares its process | Correct: 3,550 lines, and `service.py` builds the portal with the broker object itself | W13(c) |
| A fast flood can still delay a handoff | Correct, recorded. D36(8) and step 63, unmerged, narrow who can connect at all | SPEC §8 |
| A mail or HTTP operation can hold things up | **Half out of date.** Since step 62 mail uploads without the lock. An HTTP request of at most 1 MB is still written under it | SPEC §8 |
| Uncertain effects can hold budget indefinitely | Correct and deliberate (invariant 4). See [held effects](#held-effects) | SPEC §8 |
| Purser can't judge disclosure, correctness or meaning | Correct, accepted as in-scope misuse (D9) | SPEC §8 |
| Typed operations should be the default, raw HTTP a legacy path | **Partly done.** A signed root can't grant raw access to an endpoint a typed operation covers (D32-C2). Every other API is raw only, and typed operations can't be approved one at a time | SPEC §8 |
| Add amount ceilings, named customers, branch rules, recipient lists | **Already there:** Stripe customers and ceilings, pull request base branches, recipient envelopes and spend pools | D31, D32-C2, D32-C3 |
| Approvals should show recipient, content and diff together | **Already there,** in full, with diffs for text up to 20,000 bytes a side. Cost and uncertainty are missing. See [approval text](#approval-text) | `display.py` |
| Lost provisioning replies are unresolved | Correct, tracked | X02 |
| Out-of-date or offline device notices are unresolved | Correct, tracked | W08 |
| Restore can't undo outside effects | Correct, and by design: the fence ends authority (D35-C3) | D35-C3 |
| The journal has no retention rule | Correct, recorded, and undecided. Retention is the owner's (D4) | SPEC §8, note 26 |
| Workers may keep what they read | Correct, accepted for the first version (D9) | SPEC §8, note 28 |
| Add a control plane for health, held reservations, approvals and stale grants | **Mostly there:** the operator pane, `status` and `check` show all but age. No alerts | D28, step 53 |
| Define a supported-release test matrix | **Partly there:** a written policy, and refusal tests across tagged releases. Bosun's side is open | X07 |
| Add provider status lookups and reconciliation | Partly there: mail settles from the mailbox copy, Stripe by a keyed resend. GitHub and Gemini have neither. See [held effects](#held-effects) | D26, D29 |
| Package setup for normal users | **Decided and in progress** the same day | D36, W14 |

Its expansion ideas are mostly in [review 67](67-status-uses-and-capabilities-review-2026-11-10.md) (repository, invoicing and support agents, scheduled reports) or deferred notes. Federation, enterprise deployment and inter-organization use go beyond D35(1) and D36, which cover Matt's machines and a few invited people. None is recommended now.

## The portal in its own process

**What the risk is today.** The portal's web server runs as threads of the service. A flaw there that ran an attacker's code would reach the Locker's data key in memory, every credential, the database and every authority check. Python makes that kind of flaw less likely than logic mistakes, and the portal is small (828 lines) with strict host, origin, size and method checks.

**A separate process alone protects little.** The service is a systemd *user* unit, and everything it owns is guarded by the user's identity:

- the state directory and its files are 0700 and 0600, owned by that user;
- the operator socket accepts any process with the same user ID (`_same_user` in `service.py`), and it can confirm a person's first key and change an envelope;
- with the `file` Locker the key is a file that user can read, and on systemd 256+ the `linux-tpm` credential is scoped to that user, so the same user can ask for it to be opened.

A portal process under the same user could use all three. The operator pane already is such a process, but it listens only on localhost. This is from reading the code, not from an attack.

**What the step would need:**

1. **Confinement.** The process sees its own code, assets and TLS certificate: no state directory, operator socket, user bus or home. Bubblewrap is already a requirement and is the first candidate. Whether it, or systemd's own sandboxing, starts inside the service on Ubuntu 24.04 and 26.04 has to be tried on the VM.
2. **A narrow channel.** The portal and the notifier use about 35 distinct broker calls. The portal gets a fixed list of requests on its own socket, never the operator's.
3. **Checks stay with the broker.** Sessions, challenges, the creation check for a new passkey and "this session's device signed this" are in `portal.py` today. They must move to the broker's side; otherwise a compromised portal can claim to be any signed-in person. Grant handles, which `_pending` holds now, must not cross the channel.
4. **The notifier stays with the broker,** since it reads its signing key from the Locker.
5. **A vulnerable build** for each new boundary, as for any step.

**What it still wouldn't fix.** The portal supplies the page. A compromised one could show one text and ask for a signature on another waiting request (accepted in D33, within G8), and read what signed-in people read through it. The agents' listener also faces the network from the broker process.

**Recommendation: yes, as one step of its own, with confinement as part of it.** D36 slice 2 puts more in the portal, so the move costs more later. If Matt wants slice 2 first, step 63's private-networks rule makes waiting reasonable, but the move should still come before W06. Splitting `broker.py` stays separate and later, as [step 62](../../gateway/reports/gateway-62-review-findings.md#for-matt) recommended.

## Held effects

An uncertain HTTP call settles only by a resend, and only for an account marked idempotent (`_http_reconcile` in `broker.py`). The flag is off by default and Bosun's Gemini setup leaves it off; an uncertain GitHub or Gemini call then stays uncertain for good. The harm is smaller than the review suggests: a held unit counts the same as a spent one, so an uncertain call costs what a successful one would.

What is missing is sight of it. `check` gives a count, and the pane lists held effects without saying how old they are. Nobody is told when one won't settle by itself. *Suggestion:* show the age and whether it can still settle, in `check` and the pane. A GitHub lookup by a marker the gateway writes, suggested in review 67, could settle those calls properly.

## Approval text

The signed text shows who asked, the recipients, the account and the full content or a diff. The time left is shown beside it. It doesn't say that approving spends the approver's own budget (D19), how much is left, or what happens if delivery is uncertain.

A grant request is harder to read: raw field names and lists, a lifetime in seconds and money in minor units (`root_request` in `display.py`). No person besides Matt has read either kind, and the reader cards have only been answered by models ([review 60](60-reader-cards-ai-pilot-2026-10-15.md)). *Suggestion:* reword the grant text, and add the cost line, before D36's trial with someone new. Changing the text changes what devices sign, so it needs its own step.

## The review as received

```text
Overall assessment
Purser is unusually mature for a research prototype. The strongest parts are its repeated commit/handoff authority checks, shared delegated budgets, crash-safe uncertain outcomes, exact-effect approvals, credential custody, and vulnerable-build test discipline.

The project has moved beyond a security concept: there is a working gateway, SDK/MCP client, phone portal, deployment tooling, and a real orchestrator in Bosun.

Major strengths
The core invariant is coherent: authority narrows, cascades through revocation, is rechecked before external effects, and is recorded through a durable commit path.
Effect semantics are thoughtful: uncertain delivery differs from failure and refund, operation IDs prevent accidental replay, and shared budgets survive delegation, retries, and crashes.
Credentials remain outside agents: HTTP and mail credentials live in the Locker, and the gateway constructs and redacts external requests.
Test quality is a standout: most protections have vulnerable builds, independent observation, process-crash coverage, and planted-bug validation.
Operational direction is credible: migrations, snapshot/restore, upgrades, setup checks, TPM-backed credentials, and a real Ubuntu 26.04 VM run distinguish this from a purely theoretical prototype.
Bosun demonstrates practical integration: its signed setup, typed model calls, confined workers, resumable ledger, and golden-path rehearsal provide a meaningful first workload.
Documentation is unusually disciplined: SPEC.md, STATUS.md, docs/decisions.md, dated reports, and open questions remain reasonably synchronized.
Highest concerns
1. Production security evidence is still incomplete
The 1,667 gateway and 422 Bosun tests, process evidence, and hardware VM run are strong but not substitutes for an outside human security review.

The explicitly remaining items are:

Human and browser security review under W09.
Independent source review of gateway steps 52–62 and Bosun slices 10–13.
CI run on GitHub.
Real iPhone decline, revocation, renewal, pane, and certificate-renewal checks.
Real TPM recovery and rewrapping.
Power-loss testing; only crash and disk-sync ordering are tested.
2. The trusted base is still too concentrated
broker.py remains large, and the portal runs in the broker process. A flaw in portal-facing code can therefore sit beside credentials and all authority state.

Best near-term architecture change: move the portal to a separate process, reducing its blast radius before splitting the broker internals. Then split broker.py later as a behavior-preserving refactor.

3. Availability and resource exhaustion need more attention
The protocol now limits unsigned connections and held replies, but a fast flood can still displace legitimate work or delay a handoff.

A mail or HTTP operation can also hold meaningful state, and uncertain operations can reserve budgets indefinitely until provider evidence arrives. This is conservative but creates resource-pressure and queue-accumulation risks that need operational monitoring and escalation.

4. Model and provider semantics remain underdeveloped
Purser prevents unauthorized calls and credential exposure, but it cannot reliably judge:

Whether a model call creates harmful disclosure.
Whether an invoice is correct.
Whether a GitHub write is semantically appropriate.
Whether provider output is untrusted or actionable.
Whether downstream work completes after the gateway received an HTTP success.
Typed operations are the right direction. This should become the default for consequential integrations, with raw HTTP retained as a legacy or low-level capability.

5. Approvals have a usability problem
The exact-effect contract is strong, but approvals may become:

Too frequent.
Too difficult to understand.
Overly detailed.
Easy to accept reflexively.
Task context, recipient, content/diff, deadline, budget impact, and the exact text should be presented together with a clear stop and uncertainty explanation. Approval intelligence should remain assistive: agents may recommend, but only the person decides.

6. Recovery is not fully solved
Locker recovery, key rewrapping, cross-machine TPM state, lost provisioning replies, and offline/out-of-date device notices remain unresolved.

More importantly, rollback and restore are authority fences but are not business-continuity systems: external effects can already exist, and restoring state cannot undo them.

7. Data-retention boundaries are weak
The journal grows without a retention rule, and task workers may retain private information after revocation. Current-access privacy is implemented; persistent-output compartments and post-read disclosure controls are not.

Improvements to prioritize
Complete a live end-to-end rollout on Matt’s real service: upgrade, envelope cutover, phone enrollment, TPM, real email, and real model provider.
Run W01 and W09 before expanding the gateway’s trust surface.
First pass of CI and portal separation.
Add policy for journal retention and durable snapshot archival.
Improve signed text rendering and approval previews, especially for account changes, object diffs, and envelopes.
Make operation schemas more semantic and less “endpoint-shaped”: amount ceilings, named customers, branch rules, recipient lists, and explicit side-effect declarations.
Add a formal control plane for metrics, provider health, held reservations, pending approvals, and stale grants.
Define a stable supported-release test matrix rather than relying mainly on forwards-only protocol compatibility.
Add provider adapters for observability and reconciliation: event receipts, status lookups, partial-completion semantics, and cancellations.
Package MCP and SDK setup more strongly for normal users rather than an operator or expert.
Good expansion avenues
Near-term, high value
GitHub issue and PR agent workflow: bounded repository, branch, user, and operation scope.
Document drafting and review: immutable input versions, diff publication, owner/share restrictions, and human approval.
Accounting/workflow automation: typed invoices, spend ceilings, named vendors, duplicate detection, and evidence retention.
Customer-support agents: tenant isolation, per-case access, reply limits, and escalation to a human.
Scheduled reporting: Bosun is already a strong base for finite-period, recurring, resumable work.
Operations assistants: inspect, diagnose, and propose a restart, but require a separate narrow privileged helper for execution.
Medium-term
Federation: multiple gateways can share scoped, signed, short-lived invocation tokens.
Remote runtime attestation: pair a session key with verified code or workload identity.
Offline work: useful for computation, but not safe for effects until revocation, measured time, and reconciliation semantics are specified.
Private-task compartments: prevent later disclosure from authorized copies or remote model context.
Workflow runtime integration: Temporal, queues, or dependency engines can coordinate work, while Purser retains effect authority.
Longer-term
Operating-system integration: the same authority model could mediate files, camera, microphone, network, clipboard, and privileged OS operations.
Enterprise deployment: multiple owners/operators, policy administration, grouping, legal holds, audit retention, and break-glass procedures.
Inter-organizational transactions: a supplier gateway could accept attenuated credentials and make binding commitments for a specified exchange.
Suggested usage now
Use Purser today for sandboxed or single-operator workflows, not yet as a general production authorization platform.

Its strongest practical fit is:

An agent reads explicitly mapped data.
It produces a versioned artifact.
A named person approves an external send or state change.
The gateway holds the credential.
The effect, grant, and outcome are retained for inspection.
Work is finite and revocable.
The strongest first real deployment is a document-report-email workflow with a narrow recipient envelope. Bosun already demonstrates that shape.

Bottom line
Purser’s key architectural insight is sound: authority, execution, budgets, and outcome accounting should not be separate layers. The project has already proved that integration is feasible under hostile agents and real process failures.

The remaining work is not primarily inventing more authority primitives. It is deployment, independent assurance, usability, process separation, recovery, retention, and provider semantics. If Purser reaches those disciplines, it could become a genuinely useful security boundary for consequential agent workflows rather than only a persuasive research prototype.
```
