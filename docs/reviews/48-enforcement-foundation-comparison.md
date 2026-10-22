# 48. Compare foundations by what they can prove

**Proposed assessment — 2026-10-03.** A conceptual comparison extending [note 06](../design/06-substrate.md). It does not choose a kernel, start a prototype, or supply a build plan. Sources below describe candidate primitives; the project has not verified a configuration on this Windows host or any Linux/capability system.

My recommendation remains to evaluate the smallest isolated authority boundary before committing to a whole OS foundation. A new kernel is not required merely to ask the service question, and an existing sandbox is not proof that the whole proposed contract works.

## The choice is about the boundary

| Foundation direction | Useful conceptual role | What still has to be supplied |
|---|---|---|
| Confined workers with a trusted broker on an existing host | Examine actual hostile code, bound resource interfaces, and service/commit behavior while relying on the host's isolation | Closed alternate routes, protected context/peer binding, live grants, object/version semantics, budgets, durable outcomes |
| Capability-based kernel and services | Make resource authority and inter-domain communication explicit in the foundation | Desktop policy, trusted UI, expiry/time, versioned storage, semantic services, recovery, compatibility |
| New kernel and complete substrate | Explore a system whose primitive model is designed around this contract | Evidence for all new isolation, drivers, boot, storage, scheduling, and authority code in addition to the policy |

This table does not rank engineering effort numerically. The size and quality of the trusted implementation matter more than a foundation's label. A working confined host experiment would establish a bounded claim, not prove that the host enforces the proposed owner model everywhere.

## Linux: useful restrictions are not the whole authority system

The kernel's seccomp documentation describes system-call filtering as an ingredient for a sandbox and explicitly leaves logical policy/information flow to additional mechanisms. It also documents inheritance and user-notification facilities. See [Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html).

The Linux seccomp interface warns that continuing an intercepted syscall can race with changes to pointer arguments. A supervisor that inspected an earlier pathname cannot assume the continued operation uses those same bytes. See the warning for `SECCOMP_USER_NOTIF_FLAG_CONTINUE` in [the kernel interface source](https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/seccomp.h).

**Design inference:** a boundary that executes a normalized, copied, authorized operation through its own restricted resource interface is easier to reason about than "inspect the worker's memory, then let its original arbitrary syscall proceed." That inference does not select an interception API or prove an emulating broker correct.

Landlock and other host controls may reduce alternate paths. As note 06 records, ordinary file descriptors with rights retained at open do not automatically supply this project's later expiry/revocation checks. A candidate profile must avoid handing a hostile worker an equivalent unchecked raw route.

No Linux mechanism/configuration is claimed to close the full route inventory here. Inherited descriptors, process control, shared memory, devices, networking, loading, and helpers remain explicit proof obligations.

## Windows: the current host is also a possible research host

Microsoft documents AppContainer isolation for files, registry, network, processes, windows, and device resources, with user/application identity and brokered access in some cases. That supplies relevant containment ingredients on a platform the project already uses. See [AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation).

**Design inference:** a properly confined worker plus a separately protected broker could be a candidate for the bounded service question. AppContainer identity alone does not describe a particular task's delegation, live parent chain, semantic recipient, or consumption ledger. Those require the proposed authority manager and actual binding to the worker context.

Do not grant general Internet/file powers and then claim that the worker is restricted to its broker's one invoice/send operation. The host profile must close the direct routes, and the broker must not offer an arbitrary-command escape. Its configuration and protection from the worker still require evidence.

This does not claim that an AppContainer is immune to every host vulnerability or that this particular machine has a verified profile. It means a Linux installation is not conceptually necessary just to consider existing-host isolation. The experiment's actual mechanism can be selected later.

## seL4: capabilities help, while policy remains above them

seL4's capability tutorial describes unforgeable resource authority, and its API includes operations to copy/mint capabilities and revoke children. These are useful primitives for explicit authority. See [Capabilities](https://docs.sel4.systems/Tutorials/capabilities.html) and [seL4 API reference](https://docs.sel4.systems/projects/sel4/api-doc.html).

The IPC badge evidence discussed in [note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) can help bind a service request to the capability route used. The system still has to control which routes a hostile context can reach and interpret that evidence under the correct grant.

**Design inference:** kernel capability revocation does not, by itself, supply the entire future-effect contract for work already admitted into an application service's queue. The service's current-state gate, dependencies, and commit ordering still matter. Nor does a kernel capability intrinsically describe "one email this day," an immutable report release, or a recoverable owner's declaration.

The verified-kernel distinction in note 21 remains: whole-system trust includes configuration, boot, hardware, and the services around the kernel. A capability foundation may fit the desired model well; it cannot substitute for testing these upper contracts.

## What each candidate must answer

Before calling any configuration suitable, identify:

- Which boundary assigns the real worker/context identity and prevents another context's authority from being substituted?
- Which component owns the only route to the protected object store and receiver?
- How do open references, copied handles, helpers, and queued work encounter current revocation/expiry checks?
- How is the relevant publish/dispatch ordered with namespace/policy changes and budget reservation?
- What survives a crash, and when is an uncertain attempt allowed to consume or release its allowance?
- Which trusted component interprets the service's finer recipient/amount vocabulary?

These are acceptance questions, not configuration instructions. A missing answer narrows the claim rather than becoming a silent assumption.

## Evidence levels must stay consistent

A deterministic state model can check logical transitions while trusting its own representation. Actual isolation requires a protected boundary against hostile code and observation of the real chosen store/receiver. A process is one possible boundary; a separately justified compartment/runtime boundary may be another.

The two-stage brief in [note 20](../../archive/proposals/20-service-prototype-brief.md) currently names an isolated process experiment for that second stage. It does not rule out a different genuine isolation mechanism later. An ordinary mutable task label or cooperative API convention is insufficient in any foundation.

## What I would defer

Do not choose the whole desktop's kernel based on whether a policy sketch looks elegant. First clarify the route closure, peer binding, object scopes, and commit/crash contract for the bounded service claim. Then compare how the candidate foundation affects the trusted code and supported workloads.

A new substrate may still be the hobby project's destination. The uncertainty worth reducing now is whether the central contract can be enforced usefully, and which foundation preserves it without reopening ambient paths. None of the sources or paper tables settles that result.
