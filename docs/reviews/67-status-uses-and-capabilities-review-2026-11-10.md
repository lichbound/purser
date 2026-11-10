# 67 Status, usefulness and capability review

**2026-11-10. Review by Claude, requested by Matt.** Scope: revision `46336cc` (gateway step 41, Bosun slice 9). Sources: [STATUS.md](../../STATUS.md), [SPEC.md](../../SPEC.md), the [decision log](../decisions.md), the step 34–41 reports, reviews [63](63-gateway-usefulness-and-orchestration-review-2026-10-16.md) and [65](65-purser-bosun-deep-review-2026-10-17.md), and a targeted read of `gateway/purser` and the SDK. This was a read-only review: no test was run, no file other than this note and its index row was changed, and the live service was not inspected. Everything below is a recommendation for Matt to decide, not a decision or an addition to the approved work. The specification and decision log remain authoritative.

## Summary

Purser is a working research prototype of an authority gateway whose design and code are well ahead of the evidence that the current version works on real hardware. The enforcement core is strong and unusually well tested. The last eight steps exist only in the repository, and the live service is on an older build.

Three conclusions:

1. **The order of the remaining work is the main risk.** Live cutover (W06) is planned ahead of Locker recovery (W04), real-device proof (W02) and an independent review of steps 40–41. All three should come first.
2. **Finished and tested, it is materially useful for a narrow class of work:** recurring or unattended jobs that send or spend something. For interactive agent work it would mostly sit unused, because those actions go around it.
3. **Two additions decide whether it becomes broadly useful:** typed HTTP operations, and connectors to things already in daily use, starting with local files and Git hosting.

## 1. What the project is now

| Aspect | State |
|---|---|
| What it is | A Python service between agents and mail, documents and HTTP APIs. It issues bounded, expiring, revocable authority, performs every effect itself and records who authorized it. Bosun is a separate orchestrator that uses it as an untrusted client |
| Core maturity | About 1,070 gateway tests and 340 Bosun tests at step 41. Each protection has a deliberately broken build. Crash and concurrency behavior is tested across real processes |
| Real-world evidence | Real mail through iCloud with Touch ID approval, Gemini and Stripe test mode without the agent holding a key, and an MCP server under Claude Code. All of it on the earlier, operator-issued design |
| The gap | Steps 34–41 (Locker, accounts, signed roots, signed accounts, device notices, client onboarding, document ownership) have only synthetic evidence. None has run on real devices or the live service |
| Review | Steps 34–39 have a Claude review with findings resolved or decided. Steps 40–41 were written and checked by the same model. The red-team rounds predate most of the current surface. The outside human review (W09) has not started |
| What it is not | Production software. It has one person, one operator and one machine, one lock around all checks and commits, and no connection limits |

## 2. Sequencing

The handoff's order is D31(4), then Bosun's signed-root adoption (W05), then cutover (W06), with Locker recovery (W04) and hardware checks (W02) after. Recommended changes:

1. **Decide Locker recovery (W04) before cutover.** After cutover, real credentials sit behind a TPM wrapper with no recovery path. Losing the TPM, user or path binding locks every credential effect.
2. **Run the hardware checks (W02) before cutover.** Cutover is durable and survives removal of the configuration. After it, a passkey signature is the only way to issue a root. A Windows Hello or phone QR failure found afterwards leaves no way to issue authority.
3. **Rehearse cutover on a disposable copy of the service state.** Upgrade, `doc own`, enrollment, a signed root, a share and a revocation, with real devices, recorded in a report. This closes most of W02 and removes most of the risk in W06.
4. **Freeze a revision and red-team it before cutover.** A third round, by a different model, against steps 34–41. The share and re-share liveness logic in step 41 is the newest and least-examined code, and several of its checks are reachable today only by editing stored rows.
5. **Do W05 by moving Bosun onto `purser_client`.** D27 deferred that move. The SDK now has request, status and adopt with durable retry bindings. Writing the same flow again in Bosun's own client duplicates the riskiest client logic.

### Points to settle in D31(4) before coding

| Question | Recommendation |
|---|---|
| Does a tightened envelope affect live roots? | Yes. Recheck the envelope at every use, as the object basis is |
| Can an approval exceed the approver's envelope? | No. Otherwise an approval is a way round it |
| What is the canonical form of a domain? | Fix case, trailing dot and internationalized names before matching, in the same style as D15 |
| Where does the public-provider list come from? | A short list in the repository, changed only by a logged decision |
| How is a pattern shown to the signer? | In words that read as "anyone at this domain", never as a bare `@example.com` among addresses |

## 3. Gaps not in the register

- **Journal growth.** `journal.py` mirrors every entry in memory, and `find` and `outcome` scan the whole list. Entries carry no timestamps. A standing service slows down and grows without bound. Indexed lookups and timestamps would also answer X06 and most of X04.
- **Admission limits.** Review 63 ranked these first and they are still open: connections, pending approvals, pending root requests and delegation depth. I found no rate limit on `root.request`, so an enrolled client may be able to flood a person with notices. This needs a test before it is called a finding.
- **Read budgets.** Reads are unmetered, and reads are how documents reach a model provider. A read quota per grant is the cheapest bound on that disclosure.
- **HTTP response size.** Replies are cut at 64 KB (`MAX_RESPONSE`). A long model reply becomes invalid JSON.
- **Test cost.** A pre-commit run is about 30 minutes by the step 41 figures, and nothing runs it automatically. One local script that runs the whole discipline in parallel would help.
- **Small staleness.** The SPEC header says "updated through D30" and includes D31. Its section 11 labels the gateway README as `prototype/README.md`. `.mcp.json` is untracked and contains a home path.

## 4. Is it materially useful?

Yes for Matt as a single user, narrowly. Not yet for anyone else.

**Where the value is real:**

- **Key custody.** Agents call paid APIs without holding the key. A leaked or steered agent costs a bounded number of calls, not a credential. This needs nothing further.
- **Exactly-once effects.** One mail and one filing however often the process crashes. Agent frameworks usually retry blindly.
- **Approval of the exact effect.** Signing the precise email on a device is better than an allow-or-deny prompt, because it survives the agent changing its request afterwards.

**What limits it:**

- **Three tools.** Mail sending, documents in its own store, and HTTP. Real files, a shell, a browser, a calendar and an inbox all go around the gateway.
- **Coarse HTTP grants.** A grant bounds method and path, not what the body does. That is adequate for a model API and weak for anything that moves money or changes records.
- **Ceremony per task.** Request, sign and adopt is a lot for a quick job.
- **Its own document store.** Documents enter by an operator command. Agents cannot work on files where they live.

Testing makes it trustworthy. Typed operations and one or two connectors make it worth routing work through. Separately, the enforcement results (shared budgets across delegation, `uncertain` as a real outcome, broken-build evidence) have research value whether or not the service is used daily.

## 5. Usage scenarios

| Scenario | Needs |
|---|---|
| A coding or desktop agent with bounded authority through MCP: these notes, this document, mail only to Matt, three sends, until Friday | Nothing new |
| Scheduled reports: read fixed inputs, draft, one mail after approval of the exact text | Nothing new for the manual run; W05 for the standing one |
| Model calls from several agents and machines with per-agent budgets and no distributed key | Nothing new |
| Idempotent filing against an API (invoices, tickets, forms) | Nothing new for APIs with idempotency keys |
| Running an untrusted or experimental agent, where a planted instruction cannot reach a tool or recipient outside the grant | Nothing new |
| Two people sharing a document; revoking the share stops the other person's agent | D31(4) and a second enrolled person |
| A household or small-team assistant, each agent bound to its person's documents and accounts | D31(4), W02, W06 |
| Unattended recurring work renewed by a weekly signature | W05 |
| An agent with a spending limit | Typed operations and money budgets |
| Inbox triage and calendar scheduling | Mail reading and a calendar connector |
| Repository bots | A Git hosting connector |
| An outside party's agent with narrow access | Multi-tenant operation and remote-code attestation, both research |

**Poor fits:** judging content (an allowed recipient can still get the wrong thing); confidentiality after a read (a copy can be kept, and the model provider sees what it is sent); high-volume or low-latency work; and anything that needs a raw shell, browser or network route.

## 6. Tools that fit

A tool fits when the gateway can build the effect from structured fields, check what it built, count it against a budget, and later ask the receiver whether it happened.

### Strong fits

| Tool | What a grant bounds | How an uncertain effect settles |
|---|---|---|
| Git hosting: issues, comments, pull requests, branch pushes | Repository, action, branch pattern, count | Look up the created item by a marker the gateway set |
| Local files | Directory root, read or write, size | A versioned write, as documents are now |
| Calendar (CalDAV) | Calendar, time window, attendees as recipients, count | Fetch the event by its UID |
| Mail reading (IMAP) | Folder, sender or date filter, message count | Reads need none |
| Chat messages | Channel or user as recipient, count | Look up by client message ID |
| Tickets and tasks | Project, action, count | Idempotency key or lookup |
| Payments and invoicing | Amount ceiling, currency, payee, count | The provider's idempotency key |

- **Git hosting covers the most work.** Coding is where most agent activity is, and "one pull request against this repository, never a push to main" is the shape of a grant. For pushes the gateway would hold the credential and push a bundle the agent supplies.
- **Local files remove the largest friction.** A connector maps a real directory as a document root, owned by the person who mapped it. Versioning and attribution carry over.
- **Mail reading and calendar reuse existing code.** IMAP is already used for evidence lookup, and invitations are close to mail. Both are new privacy surfaces.

### Fits that need a different argument

- **Web search and page fetch.** The risk is disclosure through the query or URL. An open fetch is open-ended outbound access, which the agent never-list forbids alongside a standing delegation over private data. It fits tasks that hold no private documents, or a list of allowed domains.
- **Database queries.** Named read-only views fit. Writes fit only as named, parameterized statements held by the gateway.
- **Model calls as a typed tool.** Pin the model, cap output, and budget in tokens or cost. A small step from the current HTTP path.
- **Agent-to-agent handoff.** Fits the derive model only if the other service enforces delegations.

### Poor fits

- **Shell and code execution.** The gateway cannot build or check an arbitrary command. The right arrangement is the one Bosun uses: a sandbox with no route out but the gateway.
- **Browser automation.** Clicks cannot be read back or counted, and a signed-in browser is ambient authority. Use a typed connector to the site's API.
- **Streaming or interactive tools.** The commit path assumes one effect with one outcome.

### What to build underneath first

- **Typed operations.** One declarative description per operation: fields, constraints, consumption units, receipt and status lookup. Git hosting, tickets, chat and payments then become descriptions over the HTTP tool, not new broker code. Review 65 raised this; it is still the largest capability gap.
- **Read budgets and a disclosure rule.** A read quota per grant, and a check that a grant does not combine private reads with open outbound access. These should exist before mail reading, files or search do.

## 7. Other additions

| Addition | Why |
|---|---|
| Money and token budgets | Counting calls does not bound cost |
| Grant templates | A named finite scope the person instantiates cuts signing effort. The signed text still lists the full scope |
| Event delivery | Replaces polling for approvals and outcomes |
| Dry run and "why denied" in MCP | Helps agents and people understand scope; reserves nothing |
| A week of daily use through MCP, measured | Approval burden and unresolved-effect duration are the evidence review 65 asked for |
| The reader cards with one real person | The signed display is the trust anchor, and only models have read it |

## 8. Recommended order

1. D31(4), with the points in section 2 settled first.
2. A decision on Locker recovery (W04).
3. A frozen revision, a third red-team round, and a rehearsed cutover on disposable state with real devices (W02).
4. Bosun onto `purser_client` and signed roots (W05).
5. Live cutover (W06).
6. Journal indexing and timestamps, admission limits and read budgets.
7. Typed operations, then local files and Git hosting.

Items 6 and 7 add operation kinds, limits or wire behavior. Each needs Matt's decision before work starts.
