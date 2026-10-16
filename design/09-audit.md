# 09. File system audit

> **Status 2026-10-04 ([note 57](57-decision-sheet.md)):** Accepted (Batch A). Where this header conflicts with an inline **Proposed** label, the header wins.

## The idea

**Raised by Matt** (2026-10-02). Every action is tied to a session or a grant, so the file system can carry a robust audit record.

The model already supplies the two things an audit trail usually lacks:

- **A root.** Every human action traces to an authentication event (note 08). Every agent action traces to a grant (note 05).
- **Protection.** Deleting or truncating the audit record outside the signed retention rule needs an owner-only request (note 04; boundary decided 2026-10-02). Changing the retention rule is also owner-only.

Everything below is **Proposed**.

## Put attribution in the storage, not in a log beside it

The initial comparison used separate event logs in Windows object-access auditing and Linux auditd. Their cost, coverage, and deployment are workload/configuration questions; this project has not measured them. The proposed alternative joins attributable mutations to the versioned-storage contract rather than claiming that ordinary audit mechanisms are universally ineffective.

This design already assumes a versioned, copy-on-write file system for leases and rollback. That changes the problem:

- The difference between two versions of the file system is a record of what was written. It exists already, because rollback needs it. It is not free: metadata, indexing, retention, high-churn data, and pinned pre-update copies all take storage.
- Each published version needs attributable mutations: principal/program, authority basis, and transaction boundary. Multiple contributors and coalesced writes need an explicit rule; the storage snapshot alone does not supply it.

Result: for any file, the system can answer "which session or grant last changed this, and what did it look like before?" The same record drives rollback, lease review, and audit.

## Writes and reads are different problems

| | Writes | Reads |
|---|---|---|
| Cost to record | Proposed incremental metadata/journal cost per published mutation; not measured | Potentially high for frequent reads; workload-dependent |
| Value | Integrity: who changed what | Disclosure: who saw what |
| Proposed rule | Always attributed | Recorded when access is granted, not on every read |

Recording reads at the point access is granted fits the capability model. When a process is handed access to a file or folder, that is one event. What it does with the access afterward is not logged call by call.

Proposed defaults:

- **Agents:** access grants are always recorded. Scope alone does not bound event volume; issuance, storage admission, and protected recording reserves must bound it.
- **Humans:** recording of read access is the owner's dial.

## Making the record trustworthy

1. **Append-only and tamper-evident relative to a trusted head/checkpoint.** Chaining detects inconsistent alteration; without a known newer head, an older valid prefix or deleted suffix may be indistinguishable. Note 36 specifies that limit.
2. **No principal can rewrite its recorded origin or outcome.** Pruning under signed retention and owner-authorized exceptional deletion are explicit loss-of-evidence operations, with their own required record; they are not arbitrary edits.
3. **A copy can leave the machine.** The owner can have the record sent elsewhere, so that compromising the machine does not compromise its history.
4. **Reading the audit record is itself recorded.**

## The uncomfortable part

On a machine where owner and user are different people, this is a detailed record of one person's activity held by another. The intended attribution and user visibility need evidence; no comparison has established that this record is better than every existing alternative.

Under the collapse rule (note 02), the personal default is the person's own file history. An invited operator or approved export can still expose a bounded part of it; that access remains an explicit authority choice. On a managed machine, owner visibility and user notice are built into the relationship.

Positions to choose between, for the managed case:

- The owner sees everything. Simple, and it is what "owner" means.
- The user can always see what is recorded about them, and who has read it.
- Some part of the user's space is outside the owner's view, for example a personal area on a work machine.

Note 12 has since decided a related point: the owner cannot silently grant access to the camera, microphone, or screen. It has also decided that the owner reaches user space only with notice. **Decided** (2026-10-02): the same applies to audit. The owner can read the record about a user, and the user can see that it was read.

The second costs little and seems right. The third is a real limit on the owner and conflicts with "the owner decides what the machine may be."

## What this does not tell you

- **What a compromised machine hid.** Records can be suppressed before a copy leaves the device. Tamper-evidence detects alteration of what was recorded, not failure to record.

- **Where content came from.** Grant-level read records show that a process could read A; a mutation record can show that it wrote B. They do not show that B contains A's contents. Exact semantic content lineage remains out of scope.
- **What happened after data left the machine.**
- **Who really acted, when a background service wrote the file.** Unless the request carried its delegation, the write is stamped with the service's identity. This is the hard problem from note 05 again.

## Open

[Note 36](../archive/proposals/36-audit-and-selective-undo.md) proposes publication attribution, remembered checkpoint heads, audit-view delivery records, and conflict-aware grouped undo. It distinguishes permission to read from actual delivered audit queries, and keeps later human edits when reversing an agent's work. These are contracts, not tested storage behavior.

- Who can read the audit record, and what can a user see about themselves?
- Is any part of a user's space outside the owner's view?
- How long is the record kept? Pruning it is an irreversible action (note 04). Is routine pruning covered by a signed rule?
- Are temporary and cache files stamped too, or excluded to keep volume down? Exclusions become hiding places.
- Is the stamp per file version, or per changed block?
- What does the record look like to a person? A raw trail nobody reads is not an audit.
