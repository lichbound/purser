# Gateway step 45: mapped directories and GitHub operations

2026-11-13. The last step of [D32](../../docs/decisions.md#d32), with Matt's choices in
[D32-C3](../../docs/decisions.md#d32-c3). Agents can now work on real files where they
live, and on GitHub issues and pull requests, inside the same authority model. No live
service, private file, credential or setting was touched. Bosun is unchanged.

## What changed

**Mapped directories** (`purser/mounts.py`,
[protocol](../protocol.md#mapped-directories-and-github-operations-d32-c3-step-45)):

- **Mapping.** `purser-admin mount add NAME PATH --owner PERSON` maps a directory
  (migration **12**). Every plain file under it becomes the document `NAME:path`,
  owned by that person, so grants, signed roots, shares, envelopes and budgets all
  apply unchanged. `mount sync` imports files added later; `mount list` shows them.
- **Walking.** Every access walks the path one component at a time from the root's
  descriptor with `O_NOFOLLOW` and requires a regular file at the end. A symlink
  anywhere, a hidden name, a device, a pipe or an escape is refused, including one
  swapped in after mapping.
- **Outside edits.** An edit made outside Purser becomes its own version, labelled
  as such, before any read or write. A write based on older content conflicts
  rather than silently discarding the edit.
- **Writes** replace the real file atomically, keep its mode, and keep the prior
  content as a version. They do this only while the file still holds the content
  the write expected, checked again just before the replace. An editor that saves
  in between makes the write fail, and the person's text survives.
- **Crash between file and store.** The real file is replaced first. The write's
  durable intent records the new content's hash. Recovery publishes the version
  under the original decision only if the file holds exactly that content;
  otherwise it settles `not_published`.
- **The file store** keeps an object whose ID holds `/` in a directory named by
  its base64 encoding.

**GitHub operations** (`purser/operations.py`) add `github.issue.create`,
`github.issue.comment` and `github.pull.create` to step 44's framework:

- Limits name repositories, and for pull requests the base branches allowed.
- A pull request's head must be a branch of the same repository and not the base.
  Pull requests open as drafts by default.
- Nothing is pushed.
- Every `POST /repos/...` at GitHub is occupied, so signed roots grant these
  operations and never raw access there.
- The definitions send no `x-github-api-version` header. Allowing one would have
  widened the header allowlist for raw HTTP too, so GitHub's default version applies.

## Result

- Full gateway suite: **1169 passed** in 682.67 s (1,146 before, plus 18 in `test_mounts.py`, 4 in
  `test_github_ops.py` and 1 in `tests/process/test_mounts_service.py`).
- Process suite, **three consecutive times**: **323 passed** (406.25 s, 362.99 s, 363.63 s).
- Bosun against this gateway, disposable file profile: **339 passed** (591.78 s).
- **19 of 19 planted bugs caught** after clean baselines (22 in-process tests; 1 process test),
  each restored byte for byte. The first round had five survivors, which led to four tests:
  - a crash *before* the file is replaced must settle `not_published`, which catches recovery
    that publishes whatever the file holds;
  - an outside edit seen only at write time is a version conflict, which catches a write path
    that skips the refresh and relies on the last-moment check alone;
  - a pipe swapped in for a mapped file is refused;
  - a link in a parent of the mount path, and a non-person owner, register nothing.

Each of the five file protections has its own broken build in `VULNERABILITIES`; the GitHub
operations reuse step 44's. Outcomes are checked on the real files, in the durable store and
in the lab web service's log.

## Limits

- Agents can't create, rename or delete files; a new file needs the person or an
  editor, then `mount sync`.
- A version holds a file's bytes, not its permissions, ownership or extended
  attributes; the mode is kept on write.
- Outside edits are noticed when Purser next touches the file, not as they happen.
- There is no unmount, and a crash or an over-large tree during `mount add` can leave
  a registered mount with some files imported; the operator inspects `mount list`.
- Mapped directories must not be on a network filesystem whose `O_NOFOLLOW` or
  atomic rename semantics differ; this was exercised on WSL's ext4 only.
- The GitHub operations were run against the lab web service, not GitHub. Pushing
  code, reviews, merges and labels have no definitions.
