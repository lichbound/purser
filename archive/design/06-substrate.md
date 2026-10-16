# 06. Substrate: layer on Linux, or start from scratch

> **Status 2026-10-04 ([note 57](../../design/57-decision-sheet.md)):** Deferred until a build decision (Batch C); note 58 describes the test environment. Where this header conflicts with an inline **Proposed** label, the header wins.

**Status: Proposed.** Matt has not decided. The project is conceptual for now, so this note records the trade-off for later.

[Note 48](../reviews/48-enforcement-foundation-comparison.md) extends this comparison with source-backed host and capability primitives. It keeps an isolated existing-host experiment, a capability foundation, and a new kernel as distinct conceptual directions; no mechanism or build has been selected.

## The observation

Most of the novel policy in notes 02 to 05 can live above the kernel: principals, declaration evaluation, leases, and service provenance. Enforcement still depends on kernel/hardware isolation and closing every alternate route. A user-space policy layer alone does not supply that boundary.

## Option A: a new layer on the Linux kernel

**For:**

- Hardware support already exists.
- The interesting parts can be reached quickly.
- Existing mechanisms are candidates for a bounded experiment. None alone supplies the complete contract.

| Need | Candidate Linux mechanism and limit |
|---|---|
| Confine supported resource operations | Landlock, with supported ABI/features checked; not a complete live-expiry or exact-destination mechanism |
| Track a process family | cgroups, with membership-control rights confined; not provenance across an existing shared service |
| Attach selected security checks | BPF-LSM where the host configuration and hooks support the required boundary |
| Correlate human login context | Audit login identity; not proof of a software delegation chain |
| Restore local generations | Snapshot/deployment mechanisms; data-format compatibility and current authority remain separate |

The Landlock documentation describes permissions associated with opened descriptors, rather than rechecking ordinary reads/writes, and network rules keyed by port. These do not directly provide this design's live grant expiry or exact remote recipient. [Kernel documentation](https://docs.kernel.org/userspace-api/landlock.html). The cgroup delegation rules likewise matter if membership is used as evidence. [Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).

The experiment may need broker-mediated operations rather than exporting raw handles that remain usable after revocation. Whatever mechanism is chosen must establish that property, including inherited descriptors and alternate IPC routes. [Note 34](../../proposals/34-enforcement-and-evidence-map.md) maps the required evidence.

**Against:**

- Linux's security model is ambient authority: a process runs as a user and can touch what that user can touch. That is the model this design rejects for agents.
- Capability-style confinement has to be built from opt-in parts, against the grain of the kernel.
- Provenance across a service handoff (note 05) has no native support. Linux tells a service which process and user is calling. It has no notion of a delegation travelling with a request, so rule S1 in note 05 would have to be built as a layer every service goes through.

## Option B: a capability-native kernel

Kernels designed around capabilities already exist:

| Foundation | Notes |
|---|---|
| **seL4** | Formally verified capability microkernel |
| **Zircon** | Fuchsia's kernel. Everything is a handle; no ambient authority. |
| **Genode** | An OS framework built on capability delegation. Can run on seL4. |

**For:** capability-oriented resource protection is a closer foundation. The project could reuse an existing kernel/framework while designing its own policy and userland; it need not write a new kernel to explore a new model.

These foundations still require expiry, revocation, provenance, trusted surfaces, and service-level semantics above their primitive handles. Kernel capabilities do not automatically supply all of those policies.

**Against:** hardware support, drivers, and userland integration remain substantial work, with reuse depending on the selected foundation. No effort estimate has been established.

## The suggested approach

**Proposed.** Prototype on Linux, and keep a written list of every place Linux forces a workaround.

Each workaround, and each point where provenance is lost, becomes one line in the requirements for a capability-native kernel. If a from-scratch version is ever built, its design comes from recorded evidence.

## Two demonstrations, for when this stops being conceptual

**Proposed.** Parked until Matt wants to build.

1. **The lease.** A user makes a reversible change. It is recorded with provenance and reverts automatically unless ratified. Tests the user-agency model in note 04.
2. **The delegated run.** A tool is started with a scope, a delegator, and an expiry. Every file and network operation it performs is logged with full provenance. Then try to make the provenance fall off, especially through a background-service handoff. Tests the hard problem in note 05.

The second is the better first test, because a failure there undermines everything built on top.

## Open

- Does "completely new" mean a new kernel matters to Matt in itself, or only that the design is new?
- If Linux: which base? NixOS is the obvious candidate because the declaration model already exists there.
- Is there a middle path, such as running the new layer on Genode or seL4 with Linux as a guest for compatibility?
