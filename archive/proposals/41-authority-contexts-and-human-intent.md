# 41. Authority contexts and what human intent proves

> **Filed in the archive 2026-10-21:** Accepted D10. Context separation adopted and tested in confined workloads; arbitrary editor plugins are not confined by this document.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D10). Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Refines the per-access tool/agent distinction in [note 12](../../docs/design/12-apps.md), program identity in [note 35](../../docs/proposals/35-program-identity-and-app-storage.md), and the trusted origin contract in [note 30](../../docs/proposals/30-trusted-input-and-lock.md). It preserves the accepted rules: agents cannot impersonate humans, and ordinary picking grants access without another routine prompt.

The recommendation is to separate delegated tasks from a tool's unrelated manual permissions wherever task isolation is claimed. A signed program identity or an authentic earlier pick cannot, by itself, establish who chose a later effect.

## A counterexample inside one app

Alice uses an editor to open a tax document through the trusted picker. The editor genuinely holds session access `H` to that document. She also starts an invoice assistant under narrower delegation `G`: invoices only, one named output destination, thirty minutes.

Suppose the assistant plugin can freely access the editor's ordinary handles and service channels. It reads the tax document using `H`, or invokes a broader tool route instead of the route bound to `G`. Nothing about that requires forging a picker receipt. `H` is real and was deliberately granted to the editor.

The system can accurately record use of `H`. It cannot infer from that record that Alice chose the assistant's action or that the computation stayed inside `G`. Calling a mutable variable "current task G" does not establish confinement if the worker can choose a different available authority path.

This is G14: mixed manual and delegated authority can defeat a claimed task boundary without forging either permission. It is distinct from G12's later disclosure of a retained copy, though the two can combine.

## Three different claims

| Claim | Evidence needed | Limit |
|---|---|---|
| The person authorized this object for this tool | A genuine trusted pick and valid session access | Does not prove approval of every edit, read, or upload the tool later chooses |
| This effect occurred under this delegation | System-bound execution/call context and the actual authority paths used | Does not prove the computation's semantic motive or which input influenced each byte |
| The person confirmed this exact consequential effect | Protected presentation and confirmation bound to immutable targets and parameters | Does not prove the person understood everything displayed or resisted persuasion |

The OS should not attempt to identify "AI behavior" by inspecting the program's name, code style, or generated text. The decided distinction is about authority origin. A script, plugin, or ordinary editor can choose harmful actions within its actual permissions without being recognized as a separately granted agent.

The enforceable no-impersonation promise is that software cannot manufacture protected human evidence or relabel a delegated context as human. A tool's valid pick remains permission for that tool, not proof of human authorship of its subsequent contents. The stronger promise that every cognitively autonomous action is automatically detected and classified has no mechanism here.

## Bind authority to an execution context

Use distinct protected identities for the admitted program, its execution context, and each resource's authority basis. The same app can have a manual context and several delegated task contexts with different permissions.

| Requirement | Proposed behavior |
|---|---|
| Task creation | The trusted launcher/dispatcher binds the initiating delegation, user/domain, and permitted routes to the task context |
| Resource recipient | A handle is usable only by its admitted context or an explicitly authorized narrower transfer, not any instance of the same app identity |
| Calls and helpers | The system attaches that context through service hops, asynchronous queues, and child work; the worker cannot choose an unrelated origin |
| Available authority | The task cannot hold or obtain the manual context's unrelated handles, channels, credentials, or process-control powers |
| Context change | A protected workflow creates a separately authorized context or transfer; an app's "switch to manual" flag is insufficient |
| Commit | Check the task's actual dependencies and every supplied resource basis, preserving initiating context in attribution |

An implementation may use processes or another genuine protection boundary. This proposal does not select one. A shared address space is not automatically ruled out, but isolation inside it needs an actual mechanism that keeps the worker from reaching broader authority. Ordinary application conventions are insufficient against a hostile worker.

As prior art, seL4 delivers the badge of the endpoint capability used for an IPC call; this is protected channel evidence rather than a sender-supplied identity string. It also illustrates the need to control which capabilities a context can use. The latter is a design inference, not a claim that a badge detects human intent. See [seL4 IPC documentation](https://docs.sel4.systems/Tutorials/ipc#badges).

Research on CHERI describes dividing one virtual address space into independent compartments using capability protection. This shows why an actual protection boundary need not always be a conventional process. It does not select CHERI or establish this project's task protocol. See [Hardware support for compartmentalisation, UCAM-CL-TR-887](https://www.cl.cam.ac.uk/techreports/UCAM-CL-TR-887.html).

## Keep the app's controller trust visible

A controller handling manual work may have broader rights. If it can freely feed any manual object into the assistant, it is trusted for that transfer. Splitting out a worker does not solve a controller that implements an arbitrary "please open this path" helper.

The trusted sharing/picking route should name the destination task and scope. A person can deliberately attach another document, under the current policy, without turning the worker into the manual controller. The resulting authorized transfer keeps the task origin, lifetime, and applicable output restrictions; it does not silently enlarge its outbound grant.

The issuer establishes any new authority from the actual human event or existing fixed rule. The agent may ask for the attachment, but cannot approve it or reinterpret an unrelated earlier pick as this transfer. If the resource needs a broad standing delegation, the normal approval route still applies.

A legacy app that runs an assistant plugin with all its tool handles cannot claim this separation. It may remain useful within its whole-app scope, but the permission view must describe that actual scope. A narrow assistant grant cannot compensate for a broader independent path already reachable by the same hostile computation.

## Sharing results is also a boundary

Task results should be opened through a declared sharing route. Under the stronger G12 proposal, an unrestricted manual context cannot silently import restricted data and shed its output ceiling. A person can use the trusted exact-release workflow where policy permits it.

Do not describe this as the machine knowing that a document is safe. The release establishes authorization for the chosen version and destination. It does not establish semantic content safety or erase restrictions on every other copy.

Callbacks, clipboard handoffs, drag and drop, shared memory, debug interfaces, and app-global caches need the same scrutiny. Provenance can survive a callback while authority still escapes through another channel. Context binding and closure of alternate routes are both necessary.

## Paper checks and later evidence

| Attempt | Expected result |
|---|---|
| Invoice worker asks for a tax handle held only by the manual editor context | Denied; identical app identity is insufficient |
| Worker supplies the manual context's ID in the call payload | System retains the actual task context and denies substitution |
| Worker calls a helper that has an unrelated broad grant | Helper route preserves caller bounds; independent service misuse remains the S3/S6 trust limit |
| User deliberately attaches another document to the named task through the trusted surface | Transfer follows current policy and records the selection plus continuing task origin |
| Async task resumes after the app changes its active tab or manual selection | Its protected context does not change with app-global UI state |
| A tool modifies a valid picked object without a per-edit human event | Record authorized tool access; do not claim the person chose each byte |

Add the first three cases to T2/T4 in [note 20](20-service-prototype-brief.md) when testing multiple authority contexts. A positive manual-edit control must still work, and an intentional broad-handle leak should make the boundary fail observably.

The baseline service experiment need not solve every editor plugin. It must prevent its hostile worker from using another caller's authority and state the isolation mechanism. G14 makes the desktop extension's missing boundary explicit; no mixed-app experiment has been performed.
