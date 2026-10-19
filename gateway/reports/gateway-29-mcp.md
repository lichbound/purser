# Gateway step 29 report: the MCP frontend (D29)

**2026-10-19.** Review 65's step after the SDK: a protocol frontend, so existing agent frameworks can act through Purser with ordinary tool calls. Matt decided **D29**: an MCP server on the SDK, minimal stdio with no new dependency, with operation IDs derived from content.

## What changed

- **`gateway/sdk/purser_mcp`** (`python3 -m purser_mcp --identity FILE --task NAME`), about 300 lines on the SDK ([README](../sdk/purser_mcp/README.md)).
  - **One server is one Purser agent.** It holds the agent's enrollment, made when it enrolled with an invitation, and calls Purser through the SDK. The model sees eight tools and never a handle, key, or API credential:
    - `purser_authority`
    - `read_document`
    - `write_document`
    - `send_mail`
    - `http_request`
    - `request_approval`
    - `approval_status`
    - `check_outcome`
  - **MCP's stdio transport:** JSON-RPC 2.0, one message per line, with `initialize` (negotiating 2025-06-18, 2025-03-26 or 2024-11-05), `tools/list`, `tools/call` and `ping`. Notifications get no reply. Unknown methods, unknown tools, malformed lines and non-objects get the standard JSON-RPC errors. Nothing but protocol goes to stdout.
  - **Results the model can read:**
    - a refusal is a tool result with `isError` and Purser's reason, not a protocol error;
    - "uncertain" comes with what it means (maybe done, allowance held, don't redo it differently);
    - a lost reply says to repeat the identical call.
  - **Operation IDs from content:** `mcp:<task>:<tool>:<sha256 of the exact arguments, 32 hex>[:r<repeat>]`.
    - An identical call, whatever its key order, acts once; a retry or a model repeating itself gets the first result.
    - `repeat: 1, 2, ...` makes a deliberate second effect.
    - Anything different (a word, a recipient, another tool or task) is a new effect.
  - **Approvals:** `request_approval` takes one of the three effect tools and its own arguments, translated to the wire's exact form, so the later call with `approval` matches the approved fingerprint.
  - **Server instructions** tell the model the grant is the boundary, refusals are final, and how approvals and uncertainty work.

**Vulnerable controls** (`--vulnerable`, tests only):
- `random_operation_ids`: each call gets a fresh ID, so a retried call acts again;
- `handles_in_output`: the agent's handle reaches the model.

## Result

- **697 tests pass** (14 new). One full run (340 s), and the process tests three more times (244 each). Bosun's suite wasn't rerun: nothing it uses changed.
- **New tests** (14):
  - `tests/process/test_mcp.py` (8) drives the server over stdio against the real gateway:
    - the protocol's basics, including version fallback;
    - reads, and refusals as tool results;
    - an identical call acting once, while `repeat` acts again;
    - a recipient outside the grant refused, then sent after the person's signed approval;
    - HTTP through the gateway, the credential added and never shown;
    - no handle anywhere in what the model saw.

    Outcomes are checked in the receiver's and the web service's own logs.
  - `tests/test_mcp_units.py` (6): IDs independent of key order and the same with `repeat: 0`; different for any change; a valid task name; approval requests taking only the tool's own arguments; notifications unanswered and garbage refused.
- **Planted bugs: 9, all caught:**
  - IDs ignoring the arguments, ignoring `repeat`, or depending on key order;
  - refusals raised as protocol errors;
  - approval arguments unchecked;
  - notifications answered;
  - an unknown protocol version echoed back;
  - stdout polluted;
  - the authority tool showing everything, the handle included.

## Limits

- **Run with Claude Code (2026-10-19).** No `claude` CLI was installed, so the project's `.mcp.json` registers the server through `wsl.exe`.
  - Claude Code read `obj-notes` on Matt's service and sent one summary mail to his Gmail, inside the grant. iCloud's receipt was journaled, and Matt received it.
  - The journal shows one mail decision and the pool at 1 of 5.
  - An approval through MCP hasn't been tried with Claude Code: it needs Matt's device paired with the service.
- **Content IDs make identical effects deliberate.** A model that really means to send the same mail twice must say `repeat`. A model that changes one character gets a new effect, which the grant and budget still bound.
- **Tools only.** No MCP resources, prompts, or sampling. Documents are read through a tool, not listed as resources.
- **The grant is still interim** (operator-issued) until person-signed grants (D28, phase 4).
