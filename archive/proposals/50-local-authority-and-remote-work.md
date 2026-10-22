# 50. Local authority and remote work

> **Filed in the archive 2026-10-21:** Working spec, Batch B. Local handoff and remote-stop limits adopted; revocation does not delete remote plaintext or stop outside compute.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Working spec (Batch B): adopted for the prototype, expected to change. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Clarifies the location of the revocation/commit guarantees in [note 19](19-capabilities-and-service-commits.md), remote-service limits in [note 13](../../docs/design/13-threat-model.md), and ordinary task wording in [note 29](../../docs/proposals/29-everyday-workflows.md).

The recommendation is to describe the local enforced boundary first. A remote job already dispatched is an external effect. Local grant revocation cannot, by itself, prove that the remote party stopped, deleted its copy, or recalled another effect.

## Four different locations of work

| Work location | What the local system can enforce | Additional limit |
|---|---|---|
| Confined local worker/helper | Current object, context, grant, output, and commit checks at closed local routes | Known plaintext remains; trusted enforcers must actually mediate the routes |
| Local guest or compatibility runtime | Declared host bridges and their current authority | Guest-internal copies/behavior need their own boundary; unsupported bridges weaken the claim |
| Remote worker requesting local resources | Current authority at the local resource/dispatch gate for each permitted request | Authentication and route binding are required; remote memory already received is outside local control |
| Remote job after dispatch to an outside service | Stop future local reads/uploads and record cancellation/status traffic under its valid route | Remote continuation, deletion, retention, and final side effects depend on that service's contract |

The accepted S3 trust in a semantic service remains. An outside provider may enforce declared methods, but the project has not specified a universal remote authority protocol. Calling the remote component a helper does not put it inside the local enforcement base.

## A cloud invoice task

Suppose a local invoice task is authorized to send selected inputs to one model service and receive a report. The selected endpoint is an approved recipient of those inputs. That is already a disclosure, even if the API calls the operation "analysis" or "download result."

When the person stops the task:

- Further local reads and outbound units under that task stop at the defined gates.
- Inputs already handed off cannot be made unknown to the provider.
- A cancellation request may be issued only under a separately valid, narrowly defined control route; it is not evidence of successful cancellation.
- Report publication into the local result store still requires valid current write authority.
- The status distinguishes requested cancellation, confirmed cancellation under the provider contract, completion, and uncertainty.

A local stop should not say "remote work ended" unless the receiver supplies adequate evidence under its actual semantics. A job identifier and a successful network response can be useful, but their meaning must be specified.

If the provider later returns a report, an expired task cannot use that reply to resurrect its result-folder grant. Preserve already published local work. A later result retrieval/import needs a currently authorized route; it does not automatically repeat the original job. The default need not invent an unlimited late-delivery permission.

The trusted recorder may update the outcome of an earlier durable attempt when evidence arrives. That is accounting under its fixed platform responsibility, not the expired worker acquiring new data/write authority. Untrusted reply content is not permission and must not execute as code or change policy.

## Remote tokens need a currentness contract

A signed grant can prove who issued its contents. A disconnected recipient cannot infer an unseen later revocation merely from that signature. If it is allowed to act offline until a token expires, revocation can have a delay up to that permitted interval and its time assumptions.

To promise current revocation at a remote operation, the remote enforcer needs a justified current-authority protocol and an effect ordering. Merely asking the local issuer before queueing does not protect a later effect if authority changes in between.

Possible conceptual contracts include:

| Remote contract | Honest claim | Cost/limit |
|---|---|---|
| Check through a live authority/effect gate | Defined current ordering at that mediated boundary | Work needing the check must pause when the gate is unavailable |
| Bounded offline authorization | Remote operation is permitted until its stated locally enforceable end | Revocation delivery can lag; currentness and time assumptions must be shown |
| Ordinary dispatched API/job | Local dispatch was authorized; subsequent provider behavior follows its own contract | No automatic global cascade or immediate-stop promise |

These are alternatives for review, not selected protocols. A design cannot silently keep offline availability while also promising that an unreachable authority's newest revocation is immediately enforced.

## Cancellation can itself have effects

A stop request, status poll, or result fetch sends identifiers, headers, and possibly credentials. It needs scoped control authority and appropriate traffic bounds. It cannot become a general outbound channel for the worker after its task grant ends.

A proposed cancellation route can be fixed when the original task is created: same provider/account/job, control/status methods only, bounded attempts and lifetime, no new input upload or new job creation. The trusted controller executes it under that route; the expired worker does not choose its scope.

If no such route exists, stop the local task and show the unresolved remote state. A fresh human can authorize a concrete reconciliation action later. Do not issue a broader grant merely to obtain a green status.

Cancellation acknowledgements also need effect precision. They may mean "request accepted," "queued work removed," or "no further effects after this point." Only the actual contract supports the corresponding statement. A prior disclosure or already committed purchase/message still cannot be recalled by a local rollback.

## Persistent restrictions end at their trust boundary

The stronger G12 task domain can constrain local stores and transfers. Sending its data to an approved outside recipient does not force that recipient's internal processes or backups to preserve the local ceiling.

A remote domain claiming equivalent restrictions needs its own trusted enforcers, identity/currentness, storage/output rules, and evidence. Encryption may hide content from a storage intermediary, but a compute service given usable plaintext necessarily has that input exposure. The project does not claim generic end-to-end information-flow enforcement across arbitrary services.

A provider can also relay data onward. Naming a destination bounds the local route; it is not proof about every later recipient. This is already the remote-honesty limit in the threat model and must survive the friendlier task wording.

## Paper cases

Test stop before local handoff, stop after provider acceptance, cancellation acknowledgement lost, late report after task expiry, disconnected remote token validation, and a helper that requests new local input after root revocation.

Observe the local gate and independent receiver separately. A local denial can pass while the remote job legitimately continues from earlier input. The evidence must say which boundary was tested instead of calling that continuation a failure of a stronger guarantee the experiment never supplied.

The first service experiment can keep the outside party as a controlled fake receiver. This clarification prevents that bounded result from becoming an unsupported promise about every future cloud assistant.
