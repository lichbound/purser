# 27. Compatibility without quiet host authority

> **Suitability review 2026-10-21:** Limited fit: explicit legacy adapters. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Develops the compatibility tier in [notes 01](../design/01-premise.md), [06](../design/06-substrate.md), and [12](../design/12-apps.md). No guest OS, virtualization mechanism, or Linux distribution is selected.

## The compatibility promise

Older software can keep its expected environment inside a bounded instance. It cannot acquire the host user's complete authority merely because changing that software is difficult.

The system should describe what a compatible app can reach in the same permission view as a native app. "Runs in a sandbox" is insufficient: the consequential questions are which data, devices, destinations, credentials, and bridges the sandbox receives.

## Three useful levels

| Level | Host boundary | What it buys | What must be trusted |
|---|---|---|---|
| Native app using the contract | Object capabilities and declared services | Best attribution and narrowest per-operation access | Core, trusted surfaces, and relevant service vocabulary |
| Confined older process with adapters | A private filesystem/process view and brokered host calls | Reuse familiar software with limited integration changes | The actual confinement mechanism and every adapter |
| Guest instance | Virtual devices and explicit host bridges | Preserve a larger older environment, including its internal administrator model | Hypervisor, virtual-device implementation, and bridges |

A namespace or private path view alone is not a security boundary. A guest administrator is not the host owner. The mechanism must prevent direct access to host storage, privileged services, raw devices, and credentials outside the declared bridges.

## Start with copies, add live access deliberately

Recommended first guest workflow: the person imports selected objects into the guest and exports selected results through a trusted surface. This makes the copied state and external effects visible, and avoids pretending that a whole host-home mount is a narrow bridge.

A live bridge is a separate delegation. It names objects, operations, recipients, transfer behavior, session/background lifetime, and output destinations. A read-only mount reduces writes; it does not prevent disclosure of the readable data.

Imports and exports must say whether they make a copy or preserve a live connection. Revoking a live connection stops future host reads and writes. It cannot erase a copy already delivered into the guest. [Note 28](28-retained-output-restrictions.md) examines the resulting output-policy problem.

## The bridge ledger

Before a compatibility feature is considered complete, give it a row with an enforcer and a failure case. This is the proposed minimum ledger:

| Bridge | Minimum bound | Escape route to test |
|---|---|---|
| Files | Specific objects or one explicit workspace; distinct read/write/create/delete rights | Whole home exposed through a convenience mount, link traversal, or a privileged path-opening adapter |
| Network | Named destinations for standing private-data access; live budget and expiry | Raw socket, tunnel, redirect, or proxy bypassing the effective destination bound |
| Clipboard | Trusted explicit paste/share and a named recipient | Guest polling the host clipboard or silently exporting it |
| Display and input | Its own presented window and delivered input | Observing another window, synthesizing a host confirmation, or using an accessibility bridge as general authority |
| Camera/microphone | Current owner policy plus the affected person's consent | Device passthrough that skips the normal consent broker |
| Credentials | Narrow brokered use for a named purpose/destination | Host key store, password manager, or forwarded authentication agent becomes a general signing service |
| Printing and removable storage | Explicit device, operation, and external-effect classification | Treating a guest write as reversible because its guest filesystem is snapshotted |
| Shared services | System-attached origin and scope; adapted vocabulary with commit checks | Older daemon accepts a path or account identity and borrows host authority |
| Persistence and restart | Private stored data; explicit finite background authority | Restart restores a saved host token or resets a shared quota |

These are requirements to establish, not a claim that every possible tunnel can be detected semantically. An approved destination may itself relay data; remote behavior remains outside the host's guarantee.

Legacy adapters are trusted code. They may translate a narrow operation to an older API, but cannot accept arbitrary commands or paths and then claim to enforce a vocabulary. If the adapter cannot establish the requested bound, deny automated use or require a concrete person-directed operation through a trusted surface.

## Developer tools as a practical test

A useful developer workspace needs broad access inside a project, but usually not inside the user's entire space.

Recommended profile:

- The person opens one workspace. The terminal and children receive only the permitted workspace operations, their private scratch storage, and approved tooling inputs.
- Dependency fetching uses a separate source-limited service. Build scripts do not receive open-ended outbound access merely because they need downloaded packages.
- Tests and compilers inherit at most the workspace bounds. A script's source path is not a fresh-authentication event and cannot approve authority changes.
- Publishing is a distinct effect, with a named remote and appropriate scope or an exact human-confirmed operation. A repository credential is not handed to every build child.
- Widening to another workspace is a visible trusted selection or grant change. Widening to all user data is broad approval, with the proposed fresh authentication in note 18.

This will break some familiar tools. The compatibility ledger should record that honestly: the required host resource, the adapter attempted, the remaining trust, and whether the central authority promise survives. Do not silently mark an unrestricted fallback as compliant.

Selecting a folder does not prove the person intended every later edit made by a script within it. Attribution should say that the program acted using the chosen workspace, with its program and helper lineage. It must not invent human review of the contents or effects.

## Keep the native core from accumulating old contracts

Compatibility versions should declare their contract and sunset/support status. Preserve old semantics inside their tier rather than adding permanent ambiguous exceptions to the new broker.

An unsupported authority vocabulary is a hard boundary: pause the affected integration or keep it isolated. Old code must not interpret an unfamiliar restriction as permission. The compatibility runtime itself may receive ordinary security updates without gaining wider host rights.

If a runtime requires direct hardware access or a host administrator escape, show that as a loss of the relevant guarantee. It may be an owner-authorized experimental configuration, but it is not evidence that the bounded design works for that workload.

## Evidence to collect later

Use one older editor, one command-line build workload, and one intentionally hostile guest. Try every declared bridge with forbidden objects and expired grants. Observe host effects independently of guest logs. Repeat with a deliberately unsafe whole-home mount and an unmediated socket as controls that the experiment must detect.

The first service experiment need not implement an entire compatibility tier. Its useful contribution is to establish the envelope and commit rules the adapters must preserve. Hardware isolation and cross-guest side channels remain additional research.
