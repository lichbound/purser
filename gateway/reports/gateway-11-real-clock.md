# Gateway step 11 report — real elapsed time

**2026-10-16.** Until now the gateway's clock was virtual: it moved only when the test harness advanced it. In a running gateway, such as the Mac demo, nothing ever expired: not grants, approvals, nonces, nor the 72-hour recovery wait. This step gives the gateway a real clock, following D7: deadlines count elapsed time, sleep and power-off included, and when the clock can't be trusted, deadline-bound work pauses.

## Result

- **373 tests pass** on three consecutive full runs. 22 are new, four of them in real time.
- **12 planted bugs were each caught.** One survived at first and was caught after a test was added (below).
- **Two new vulnerable builds** each let their attack through.
- **The Mac demo now runs on the real clock.**

## Two counts of time

The clock keeps two counts, because time that is only estimated is safe in one direction and not the other:

| Count | Used for | When the sources disagree |
|---|---|---|
| `now` | Deadlines that **end** authority: grants, approvals, nonces, when a recovery lapses | Takes the **larger** estimate. Authority ends early rather than late |
| `measured` | Waits that **grant** authority: recovery's 72 hours (D20) | Counts **only** time the machine measured itself. An estimate never shortens a wait |

Three sources feed them:
- **The kernel's boot-time counter** counts sleep and survives the gateway restarting, but starts over at reboot.
- **The wall clock** is a second witness, which anyone with the machine can set.
- **The boot ID** tells a restart from a reboot.

| Situation | `now` | `measured` | Certain? |
|---|---|---|---|
| Running normally | Counter | Counter | Yes |
| The gateway restarts, same boot | Counter, including the downtime | Counter, including the downtime | Yes |
| The wall clock runs ahead of the counter by more than 5 s (a paused virtual machine, or someone setting the clock forward) | Counter plus the difference | Counter | Yes |
| The wall clock is set back | Counter (ignored) | Counter | Yes |
| **A reboot** | The last saved value, plus the wall-clock gap (never negative) | The last saved value | **No**, until the operator confirms with `clock.certain` (a service had no such command until [2026-12-23](followup-2026-12-23-clock.md)) |

While the clock is uncertain:
- grants report `clock_uncertain` and refuse effects;
- recoveries report `clock_uncertain` and don't complete.

The gateway saves the clock when it opens its database and every 2 seconds after.

## Tests

| Test | Result |
|---|---|
| A grant with a 1.5-second deadline, on a real gateway process | Works, then refuses with `expired` two seconds later |
| The gateway process is killed without warning | It comes back certain, counting the time it was down; a 3-second grant issued before the crash expires on schedule after it |
| `clock.advance` on a real clock | Refused |
| The saved clock | Advances every few seconds |
| Downtime, pauses, small wall-clock jitter, and a wall clock set back within a boot (simulated sources) | Counted as in the table |
| A reboot after two hours off | `now` gains two hours, `measured` gains nothing, uncertain. After confirmation the one-hour grant is expired, and the recovery started before the reboot still has its full 72 hours to wait |
| The wall clock set 3 days ahead, then 72 real hours | Grants end at once. The recovery isn't ready a moment early, but it does lapse sooner (its lapse is a deadline), so the operator has to start again: the safe direction |
| A 12-hour jump, then 72 real hours | The recovery is ready on time and still usable |
| **`estimated_waits` control** (waits count `now`) | A 12-hour wall-clock jump makes the recovery ready 12 hours early |
| **`trust_wall_clock` control** (a reboot stays certain) | The wall clock set back two hours before booting keeps a lapsed grant alive, and the agent's send goes through. The real build refuses with `clock_uncertain` |

## Planted bugs

All 12 were caught:

- **Counting time:**
  - a pause not counted toward deadlines;
  - the wall clock counted toward waits;
  - downtime within a boot not measured.
- **Reboots:**
  - a reboot staying certain;
  - a wall clock set back rewinding across a reboot;
  - the power-off gap ignored;
  - the boot ID ignored, so a reboot is read as a restart.
- **The rest:**
  - the real clock being wound forward;
  - no starting point saved;
  - waits counting estimates;
  - no heartbeat;
  - a recovery's ready time computed on the deadline count.

The last one survived at first, because every test started its recovery while the two counts were still equal. A test now starts one after a pause.

## Found along the way

**The clock wasn't saved until the first change.** With a real clock, a gateway that crashed before its first save would have started time over from zero, and a grant's deadline would have moved later. The broker now saves the clock as soon as it opens its database.

## Limits

- **A real reboot and a paused virtual machine are simulated** by faking the three sources, not by rebooting. A crash and restart within one boot are run for real.
- **The operator confirms the time after a reboot.** D20 doesn't trust the operator with recovery, but the operator can't use this to hurry one: confirmed or not, time across a reboot never counts toward a wait. What the operator *can* do is understate the gap, so grants outlive their real deadline by up to the time the machine was off. A trusted time source, such as an authenticated network time service, would remove that; none is used yet.
- **WSL2 and sleep.** Whether WSL2's boot-time counter keeps counting while Windows sleeps hasn't been measured. If it doesn't, the wall-clock check counts the gap toward deadlines (more than 5 seconds of difference) but not toward waits, which is the intended conservative behavior.
- **Up to 2 seconds of measured time** can be lost across a reboot, between saves; across a restart within one boot, nothing is lost.
