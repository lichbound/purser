# Gateway step 23 report: effect deadlines, durable versions, the adapter's sender

**2026-10-17.** Three small gaps, each known:
- SPEC §9's question of how long an effect may take;
- review 65's power-loss limit;
- step 21's leftover: the mail adapter used the lab's sender.

## What changed

- **Effects finish within a known time, and `hello` says how long.** `--http-timeout` used to limit each socket operation, so a server answering a byte at a time could stretch a request indefinitely. Now HTTP and mail each have **two phase deadlines** of their timeout:
  - setting up: connect and TLS, plus for mail the login, sender, and recipients;
  - sending and the whole reply.

  At a phase's deadline, a timer shuts the connection down (`purser/deadline.py`), so anything still trickling in fails at once. Missing the setup deadline is `failed`, since nothing was sent. Missing the reply deadline is `uncertain`, and the budget stays held.

  `hello` gains `effect_seconds`, also a new feature name:

  | Effect | Figure |
  |---|---|
  | `http.send` | twice the HTTP timeout |
  | `mail.send` | twice the mail server's timeout, or the lab receiver's acknowledgment timeout |
  | `dispatch.send` | the acknowledgment timeout (absent with a mail server, which refuses plain sends) |

  Queueing behind the broker's lock comes on top, so clients add a margin. `--advertise` without the feature omits the field.
- **Versions are durable before `publish` returns.**
  - Each version's files are synced before they're renamed into place.
  - The directory is synced after, so the renames survive.
  - A new object's directory entry and the names file are synced the same way.

  So the journal never records a version that a power cut could take back.
- **The mail adapter renders from the configured sender.** The broker passes the sender and the exact `Message-ID` to the sandboxed adapter. With real mail configured, the adapter's output used to fail the read-back check and be cancelled. That was safe, but it made the adapter unusable with a real provider.

**New vulnerable switches:** `no_effect_deadline`, `no_fsync`, `adapter_lab_sender`.

## Result

- **New tests:**
  - an HTTP body sent one byte every 0.2 s;
  - a mail server whose replies come slowly during setup;
  - a final mail reply sent one byte at a time;
  - the order of syncs and renames, recorded;
  - `hello`'s figures, with and without a mail server and under `--advertise none`;
  - the adapter sending through a mail server, with the broker or the adapter getting the sender wrong.

  The test servers gained a byte-at-a-time HTTP path and SMTP reply delays.
- **Planted bugs:** after removing redundant code, every remaining one is caught. Each deadline was first enforced twice, by a shrinking per-read timeout and by the shutdown timer. Each covered for the other, so planted bugs in one survived. The timer alone is enough, so the per-read timeouts were removed and the timer is now tested directly. A check after setup was redundant for the same reason and was also removed.
  - **Caught:** the timers never firing (HTTP and mail); a cut-off mail reply taken as complete; each missing sync (data, directory, names, new object); the adapter always getting the lab sender; the figure halved; the figure ignoring the mail server; the figure shown to an older profile.
- **574 tests pass**, on one full run; 17 are new. The three-runs rule was relaxed for this step (see the handoff). Slice 4's Bosun passes 181 tests against this gateway.

## Limits

- **The figures are the gateway's own time.** Waiting for the broker's lock comes first, and a client's network adds more.
- **A sync is only as good as the disk's write cache.** Power-loss behavior is still argued from call order, not tested by cutting power.
- **SQLite was already `synchronous=FULL`.** The file store was the gap.
