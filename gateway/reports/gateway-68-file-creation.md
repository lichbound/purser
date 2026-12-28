# Gateway step 68: agents add files

2026-12-28. [D32-C5](../../docs/decisions.md#d32-c5), which amends D32-C3(1). Migration 14 (schema **14**); wire protocol 1.
Built on step 67 with step 66's review fixes merged in. The live service, its state and Matt's private files were not touched.

## Why

Matt wants to work on a coding project through Purser for several days, on a copy of Critter Cottage. Agents could change
mapped files but not add one: each new file needed `mount sync` by the operator and a new signature.

## What it does

- **A person signs for one folder and a number of files.** The folder is one they own that the operator mapped, or a folder
  inside it. The signed text names both, and says that nothing is replaced.
- **The agent adds files there** with `create_document`, then reads and changes them with the operations it already has.
  They belong to the person, like the rest of the folder. Folders it needs are made.
- **Nothing is ever replaced.** The file is written under a hidden name and linked to its own, which fails if anything has
  that name, including a file that appeared a moment before.
- **The count holds** across the person's root and the agent, retries and crashes. A refused file isn't counted.
- **Only that grant and the person's root gain the file.** A delegate can't add files, and gains none.
- **The portal's Connect page** offers "Let it add new files", with the person's folders and a count.
- **Long documents are read in parts** through MCP. A document over 20,000 characters was cut off, so an agent could have
  written back a file it had only partly seen.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `create_any_path` | only the signed folder | a file appears at the top of the project |
| `create_overwrite` | nothing is replaced | a person's file is lost, whether there before or just added |
| `create_uncounted` | the count | a third file under a limit of two |
| `create_unowned_folder` | only the folder's owner allows it | Bob signs for Matt's folder, and owns the file |

`mount_follow_symlinks`, `mount_no_recovery` and `no_commit_recheck` are run against the new path too.

## Result

In a cloud container (Python 3.12, Bubblewrap), 2026-12-28: **2,017 gateway tests** pass and 9 are skipped, in one full run. The Connect page's new part was run once in Chromium
with made-up answers from the gateway: it refuses a count over 200 and asks for the picked folder.

**Not yet done:** planted bugs, the four flake-prone files three times, Bosun, and the WSL checkpoint.

## Limits

- **Not on a VM or a real phone.**
- **No rename or delete.** A name whose file was deleted outside Purser can't be used again.
- **The count is of files, not their size.** Each is at most 10 MB, and smaller in practice: a request is at most 1 MB.
- **After the grant ends,** a new one must name the added files, like any others.
- **Folders made for a file stay** if the file is then refused.
- **The operator pane doesn't show** a grant's folder or what's left of its count.
