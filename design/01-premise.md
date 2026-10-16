# 01. Premise

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A); D1 sets the first target as an authority layer on an existing OS. Where this header conflicts with an inline **Proposed** label, the header wins.

## Starting point

**Decided:** This is a hobby project to design something new, not a remix of existing systems.

**Decided:** "Take the best bits of each" is not a workable approach.

## Why the best bits can't be combined

The starting argument was that a system's strengths and weaknesses often come from the same governing decisions. The table below is a historical simplification of product governance, not a description of every local permission model. In particular, an owner can administer a Linux machine; "nobody" refers to the absence of a single party governing the whole ecosystem.

| System | Core decision | What it buys | What it costs |
|---|---|---|---|
| macOS | The vendor holds the authority to break things, and uses it | Coherence, polish, one hardware target, good power management | Software is retired on the vendor's schedule (the end of general Rosetta support is the current example) |
| Windows | The vendor holds that authority, and refuses to use it | Decades of binary compatibility; the enterprise default | Nothing can be removed, so cruft accumulates: layered settings UIs, fragile servicing, two parallel kernel branches |
| Linux | Nobody holds that authority | Runs on everything; total flexibility | Cross-cutting problems get solved several times and finished never (the per-compositor Wayland automation story is the current example) |

## The question that replaces it

> Who holds the authority to break things, and what do they do with it?

The original framing below separates vendor product governance from owner control. Those operate at different levels, so it does not establish that the owner-controlled cell is absent from existing systems.

| | Uses the authority | Doesn't use it |
|---|---|---|
| **Vendor holds it** | macOS | Windows |
| **Nobody holds it** | (not possible) | Linux |
| **Owner holds it** | **this design** | (a machine that never updates) |

**Proposed:** The owner holds break-authority, and the system makes breaking cheap enough that it stops being the thing the whole OS is organized around avoiding.

## What "cheap to break" requires

**Proposed.** Combine these pieces as one owner-governed platform contract. The prior-art list motivates that combination; it is not evidence that every existing desktop lacks it.

1. **An atomic, versioned base with real rollback.** A bad change costs one reboot. Prior art: rpm-ostree (Fedora Silverblue), NixOS generations.
2. **A small, versioned platform contract with published sunset dates.** Apps declare which contract version they target. Prior art: the Linux kernel's "don't break userspace" rule, extended above the syscall line.
3. **Compatibility as a permanent tier, not an amnesty.** Old contracts keep running as sandboxed compat runtimes instead of living in the core. Prior art: Rosetta, Proton.

The one-reboot description is an aspiration for compatible base changes, not a general recovery guarantee. [Note 25](../archive/proposals/25-updates-and-rollback.md) separates code rollback from data migration, current authority state, and recovery after a malicious core. [Note 26](../archive/proposals/26-storage-pressure-and-backup.md) makes its storage assumptions explicit.

## Why a fourth option could exist at all

**Proposed refinement — 2026-10-02.** The opening is a coherent contract for delegated software authority: explicit scope, expiry, revocation, attribution, and service handoffs, connected to owner policy and recoverable local changes.

Existing systems can implement important parts. The claim worth testing is that this project can integrate them clearly enough to improve ordinary use and resist privilege laundering through services. It does not require incumbents to be technically incapable of following. [The concept assessment](../archive/reviews/21-concept-assessment.md) records relevant prior art and the narrower research claim. See also note 05.

## Snapshot of the incumbents (October 2026)

Historical context retained from the initial draft. These release claims and links have not been independently verified during the resumed design work; do not use them as evidence for the architecture or as current product guidance.

- **macOS 27 "Golden Gate"** shipped 2026-09-14 as a refinement release. It is the last major version with general-purpose Rosetta support for Intel-only apps. Siri AI shipped labeled as beta.
- **Windows 11** has two branches. 26H1 is built on a different Windows core for new silicon and cannot upgrade to 26H2. Agent features (agent accounts, agent workspace) are off by default and labeled experimental.
- **Linux desktop** has finished the move to Wayland in GNOME (X11 backend removed in GNOME 50). KDE Plasma leads on HDR and VRR. Desktop automation and remote control now depend on per-desktop portal implementations.

Sources:
- [MacRumors: macOS Golden Gate features](https://www.macrumors.com/2026/09/17/new-features-changes-macos-27/)
- [9to5Mac: macOS 27 Golden Gate now available](https://9to5mac.com/2026/09/14/macos-27-golden-gate-now-available-here-is-everything-new/)
- [Macworld: macOS 27 Golden Gate overview](https://www.macworld.com/article/3139330/macos-27-mac-features-siri-apple-intelligence-release-date-compatibility.html)
- [Microsoft Support: Windows 11, version 26H1](https://support.microsoft.com/en-US/servicing/os/windows/2026/02/windows-11-version-26h1)
- [BleepingComputer: Windows 11 2026 Update](https://www.bleepingcomputer.com/news/microsoft/windows-11-2026-update-released-heres-everything-you-need-to-know/)
- [Microsoft Learn: Securing AI agents on Windows](https://learn.microsoft.com/en-us/windows/security/book/operating-system-agentic-security)
- [XDA: Windows 11 AI agents and file access](https://www.xda-developers.com/turned-on-windows-11-ai-agents-then-immediately-revoked-their-file-access/)
- [FOSS Linux: Wayland gaming compared across desktops](https://www.fosslinux.com/157640/wayland-linux-gaming-2026-desktop-comparison.htm)
- [wayland-computer-use (PyPI)](https://pypi.org/project/wayland-computer-use/)
