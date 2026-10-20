# Bosun state written by older code

`tools/generate_slice9_fixtures.py` uses `git archive` for each pinned commit,
extracts only `Orchestrator/` into `/tmp`, and launches that slice's own `bosun`
with `tests/saved_state_driver.py` as the driver. The current migrations module
does not run during generation. Each era contains separate `complete` and
`held` finite runs because Bosun permits one run per ledger.

| Directory | Historical code | Contents |
|---|---|---|
| `slice-5` | `813c33d` | Ledger before event history, worker replay/audit databases and identities, remote channel registry |
| `slice-7` | `20e9f4c` | Ledger with existing event history, same worker/channel state |
| `slice-8` | `896ea36` | Scheduled runs, coordinator configuration, schedule reservation and metrics exports, same worker/channel state |

Every SQLite file has `user_version=0`. Unversioned JSON is retained, except
the original slice-8 metrics envelope which already declares schema 1.
`provenance.json` records the full source commit and SHA-256 of every generated
file. Do not regenerate released fixtures when changing migrations; append a
new era instead. The generator refuses to overwrite an existing era.

These are **explicit simulator fixtures**. The archived `Workflow`,
`WorkerState`, `worker.respond`, `WorkerProxy`, identity writer, scheduler and
channel registry write the state. A JSON-round-tripping in-process transport
connects the worker policy to that slice's `FakePurser`. Identity generation uses
the archived worker's identity function with a simulated client factory; it
does not claim TLS enrollment. Keys are synthetic, generated only for these
tests. No live service, real identity or mail/model credential is involved.

The simulator snapshot is kept separately from Bosun's databases, allowing the
tests to observe retained reservations, effect IDs, actual simulated deliveries,
grant issuance and publication versions independently of the coordinator.
The subprocess test additionally resumes a temporary real Purser service and
four confined workers across legacy-version reopening, observing its effects,
store files and synthetic SMTP log.

Schedule reservations deliberately retain the absolute location written by
the old scheduler. Compatibility tests assert it is retained and use a runner
that performs no filesystem access at that archived location. Everything they
open or change is under their own temporary directory.
