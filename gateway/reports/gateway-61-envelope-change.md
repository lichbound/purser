# Gateway step 61: changing a person's envelope on a running service

2026-12-12. W12(a), under [D35-C7](../../docs/decisions.md#d35-c7): Matt chose a gateway operator
command for envelopes on 2026-12-11, and approved this design on 2026-12-12. The Bosun half is
[slice 13](../../Orchestrator/reports/slice-13.md). No schema or wire change for agents or devices;
two operator operations are added. The live service, its state and Matt's private files were not
touched.

## Why

On the golden-path VM (2026-12-05) Google retired the Gemini model mid-run. Moving the analysts to
another model took a hand edit of the person's envelope endpoint in `service.json`, a restart and
`check`, and a hand edit of Bosun's saved scope ([follow-up](followup-2026-12-05.md), W12(a)). The
envelope is the operator's configuration (D4: the operator acts inside what the owner signs), so the
operator gets a command for it. The person still approves any root that uses the new entry.

## What changed

**`purser-admin envelope show [PERSON]`** (operator op `envelope.show`) prints the live envelopes,
or one person's, canonicalized.

**`purser-admin envelope change PERSON [--add-endpoint E] [--remove-endpoint E] [--add-recipient R]
[--remove-recipient R]`** (operator op `envelope.change`, each flag repeatable), in
`purser/envelope_change.py`:

1. **Refused unless the file is what the service runs.** The caps in `service.json` are read and
   canonicalized; if they differ from the live caps, nothing changes and the operator is told to
   restart and run `check`. A hand edit is never folded into a command's change.
2. **Refused for a mistake.** An unknown person (neither enrolled nor in an envelope), an entry
   named twice, both added and removed, already present, or not present, or nothing to change.
   The new caps go through the same `root_requests.limits()` as at start, so a public provider's
   domain still needs `public_domains`, and an endpoint must be a well-formed `METHOD https://…`.
3. **Saved before it is live.** `service.json` is replaced atomically (temporary file, mode 600,
   fsync, rename, directory fsync); the file it replaces is kept as `service.json.prev`, also 600.
   Only then are the live caps swapped, under the broker lock, and the change journaled as an
   operator action (`envelope.change`, with the person and the entries added and removed).
4. **Rules unchanged.** Every use of an envelope-bound root already rechecks the current envelope
   (D31-C1), so removing an entry stops live roots at once; adding one widens no root. A root
   naming the new entry comes only from a new `root.request` the person approves.

**`check`** gains "roots and envelopes": a warning listing active envelope-bound roots that name a
recipient or endpoint (typed operations included) their person's envelope no longer holds. They
are already refused at every use; the warning says why an agent's calls stop.

## Vulnerable builds

| Switch | What it breaks | Caught by |
| --- | --- | --- |
| `envelope_change_not_live` | saved but not applied until a restart | the old root still reaches the removed endpoint |
| `envelope_change_unsaved` | applied but not saved | the change is gone after a restart |
| `envelope_change_unchecked` | new caps skip `limits()` | `@gmail.com` accepted without `public_domains` |
| `envelope_change_over_hand_edits` | the compare with the file is skipped | a hand-edited budget is silently made live |

## Tests

`tests/process/test_envelope_change_service.py`, 12 tests, against a signed-mode service process
and a local web service: an approved root works on the old endpoint; the new endpoint can't be
requested before the change; after it, the file is saved and `.prev` kept (both 600), the old root
is refused `out_of_scope` with nothing reaching the web service, `check` warns, and a new root the
person approves works; the journal holds the change; a restart keeps it. Also each switch above,
every refusal leaving the file and the service unchanged, the `purser-admin` command line, and an
interim service (no caps) refused.

Planted bugs, each caught by these tests: no `.prev` kept, the "already in the envelope" check
removed, the "both added and removed" check removed, an unknown person accepted, `service.json`
written 644, and `check` blind to stale roots.

Full gateway suite, run beside a clean copy of `main` on a cloud Linux machine (Python 3.13, no
xdist): 1,439 passed here and 1,427 on `main`, with the same 153 failures and 22 errors on both. Those
are process tests whose confined peers start `/usr/bin/python3`, which on that machine is a link into
`/etc/alternatives`, outside the sandbox; none is in the files this step touches. The WSL checkpoint
(`tools/checkpoint.sh all`) passed on 2026-12-22, together with [step 62](gateway-62-review-findings.md#result).

## Limits

- The operator types the endpoint string; Bosun's `model` command prints it (slice 13).
- A person still can't see or propose their own envelope (SPEC §8).
- Not run on the live service or the VM. The VM test for W12(a) is listed in slice 13.
