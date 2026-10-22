# Gateway step 1 report — the mail tool

**2026-10-15.** The first agent-gateway step from [design note 59](../../docs/design/59-service-experiment-results.md): a real tool behind the broker, with its own logic and an external effect. The question it tests is note 59's biggest risk for a gateway: can the gateway interpret a tool request exactly the way the tool's own world will ([note 49](../../archive/proposals/49-normalization-and-request-substitution.md))?

## Result

169 tests pass, on three consecutive runs. 48 of them are new.

| Suite | Tests |
|---|---|
| Earlier phases, unchanged | 121 |
| **Mail model** (`tests/test_mail.py`): address grammar, scope in every field, injection, attachments, pinning, replay, budget, composition check, failure handling | 35 |
| **Mail across processes** (`tests/process/test_mail_tool.py`): sandboxed agents calling `mail.send` over the wire | 13 |

## How the mail tool works

The agent sends structured fields: `to`, `cc`, `bcc`, `subject`, `body`, and `attachments` given as object references. **It never sends a raw message.** The broker:

1. normalizes every address with a strict grammar and rejects anything ambiguous;
2. checks that every recipient, in every field, is in the grant;
3. checks each attachment is in scope and readable, and pins it to an exact version;
4. records a durable intent and reserves the budget, through the same path as every other send;
5. composes the message itself, with Bcc only in the envelope;
6. reads the composed message back with a standard mail parser and confirms its recipient headers match the request exactly;
7. hands it to the receiver, which delivers one copy per envelope recipient.

## What was tested

| Attack or case | Result | Control |
|---|---|---|
| `Bcc:` smuggled in the subject via CR/LF | Rejected (`header_injection`); nothing sent | `naive_mail` (hand-built headers, recipients from the headers): **the stranger got a copy** |
| A recipient outside the grant, in To, Cc, or Bcc | Rejected; nothing sent | — |
| Two addresses in one entry; a display name posing as an address; `%` or `!` routing; quoted local part; IP literal; trailing dot; Cyrillic lookalike; comment | Rejected as ambiguous; nothing sent | — |
| A raw message field | Rejected as an unknown field | — |
| Attaching the taxes file, or adding an extra field to an attachment | Rejected; nothing sent | — |
| Invoice edited while the send is paused | The message carries the version admitted, and the journal records which | — |
| Same operation ID; same ID with a different subject | Original status, no resend; `replay_mismatch` | — |
| Mail and plain sends | Draw from one budget | — |
| A composition bug that adds a recipient | Caught by the read-back check; cancelled, budget released | — |
| An unexpected composition error | Cancelled, budget released | — |
| A failure partway through handoff | `uncertain`, budget held | — |
| Crash after intent; lost acknowledgment | Uncertain until reconciled, never resent | — |

The delivered Message-ID is the broker's decision ID. The decision names the delegation chain and records To, Cc, Bcc, and the attachment versions, so the audit trail links straight to what arrived.

**Planted bugs.** Ten bugs planted in the mail logic were each caught:

- Bcc written as a header
- `%` allowed in addresses (caught only by the grammar unit test; the scope check also blocks it, because grants name exact addresses)
- display names allowed to contain `@`
- scope checked only on To
- subject never checked
- attachments not pinned
- attachment scope unchecked
- the composed message never checked against the request
- the envelope taken from the headers
- a composition failure left holding the budget

## What it showed

1. **Generic grants were enough.** Mail needed no new grant fields. A recipient set, an object scope, operations, and budget pools covered it. Everything mail-specific was *interpretation*: normalizing, composing, and checking. That's encouraging for a gateway with many tools.
2. **The gateway has to build the effect itself.** Checking a declared `to` field and then sending a caller's raw message can't be made safe. The control shows the leak, and it's the common real-world pattern (`smtplib.send_message` takes recipients from the headers). This generalizes into a rule for every tool: **agents give structured fields; the gateway renders the effect.**
3. **One interpretation, checked twice.** The strict grammar and canonical form are shared by the grant comparison and by composition. The read-back check then uses an ordinary mail parser, the kind a mail system would use, to confirm the result. That check caught a deliberately broken composer. It's the concrete form of note 49's "one effect interpretation".
4. **Pinning makes "what was approved" well defined.** An attachment is the version admitted, not whatever the file holds when the send commits. A future human-approval step can show exactly what will be sent.
5. **I found a bug in my own design.** Composing and handing off were one step. A composition error after the intent was recorded held the budget until a restart. They're now separate: a failure while preparing is a clean cancellation, and a failure during handoff is uncertain.

## Decisions this raises for Matt

1. **Budget per message or per recipient?** Today one unit covers one message to any number of authorized recipients (up to 50). A "one email" allowance can therefore reach every recipient in the grant at once. Per-recipient units would be stricter, at the cost of simple allowances meaning less. **Recommendation: per message, plus a per-grant recipient cap,** because that's how people think about "send one email".
2. **Address case.** The whole address is lowercased, so `Acct@` and `acct@` are the same recipient. Mail standards say the part before `@` may be case-sensitive, but in practice almost no mail system treats it that way. **Recommendation: keep it,** and document it as the gateway's interpretation.

## Limits

- **The trusted base grew.** `mail.py` is 183 lines inside the broker. Every tool adds its interpretation to the trusted gateway, which is note 59's first strain made concrete. A possible mitigation: tool adapters run as separate, untrusted processes that propose a rendered effect, and the broker accepts it only if its own read-back check passes. The read-back check here shows that pattern can work for mail.
- **No real mail server.** The receiver is a relay stand-in that delivers by envelope. Real servers add more behavior: aliases, forwarding rules, mailing lists. An authorized address that is itself a list reaches people the grant never named. The gateway can't see past the recipient's server.
- **Content isn't judged.** An authorized email can still say the wrong thing (D9).
- **Plain text bodies only;** no HTML and no inline images.

## Next

Note 59's remaining gateway steps, in order: the tool-call front end (agents calling tools in the JSON-RPC style common agent protocols use), the prior-art note on remote identity, then the AI-agent attacker. Making tool adapters separate untrusted processes, as described under Limits, is worth considering before the second tool.
