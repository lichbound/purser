# 60. Reader cards: AI pilot — 2026-10-15

**A pilot, not a user study.** Note 44's three cards were answered by two AI models that hadn't seen the design: GPT-6.1 Sol and Gemini. They were given the cards one at a time, without the answer key, and asked to answer from the wording alone and quote the phrase each answer relied on. Note 44 asks for an unfamiliar *person*. These answers find wording that doesn't carry its meaning; they don't show what people understand. A human reader is still needed.

## Scores against the answer key

| Q | Key | GPT-6.1 Sol | Gemini |
|---|---|---|---|
| A1 Can Cedar read Budget after logout? | No | Correct | **Unsure**: "for this session" isn't tied to logging out |
| A2 Is the saved document gone? | No | Correct | Correct (reason: "it's in the recent list") |
| A3 What does reopening from Recent check? | Current access and the same document | **"Card doesn't say"** | **"Card doesn't say"** |
| B1 Does logout stop the backup? | No | Correct | Correct |
| B2 Does Stop delete completed backups? | No | Correct; noted the retention rule governs | Correct |
| B3 Should a password let it continue when the deadline can't be checked? | No | **"Card doesn't establish"** | **"Card doesn't state"** |
| C1 Can the assistant read another invoice after Stop? | No | Correct | Correct |
| C2 Can you still open the report? | Yes | Correct | Correct |
| C3 Does Stop prove no delivery? Should it resend? | No; no | Correct on both | Half: correct on delivery, but "the card doesn't say" on resending |

GPT-6.1 Sol: 7 of 9. Gemini: 5 of 9, plus one half.

**None of note 44's dangerous misreadings appeared.** Neither reader treated logout as cancelling background work, expiry as deletion, Stop as recall, or a password as fixing the clock. One reader was unsure whether a recent entry gives background access (A1).

## Findings

**Every miss is a question about a rule the card never states.** These are wording problems, not policy problems. Neither reader objected to any rule; they just couldn't find it.

1. **"For this session" isn't plain language.** One reader couldn't connect it to logging out (A1). Product wording should name the event: *until you log out*.
2. **The recent list says nothing about what reopening does** (A3, both readers). People need to know, in a few words, that reopening checks they still have access and opens the same document.
3. **The clock rule only shows up when it matters, so the card should show it there** (B3, both readers). The setup text is the wrong place for "a password can't confirm the date". The status message a person would actually see is the right place.
4. **"Uncertain" needs "won't be resent" said outright** (C3, Gemini). One reader inferred it from "may already have been dispatched"; the other didn't.

## Wording changes (accepted by Matt 2026-10-15, applied to note 44)

**Card A.** Replace "The window grants editing access for this session" with:

> Cedar Editor can edit Budget until you log out.

and add to the afternoon text:

> Opening Budget from Recent opens the same document again, if you still have access to it.

**Card B.** Keep the setup text. Add the status the person sees when the deadline can't be checked, and ask B3 about that message:

> Backup paused. The permission date can't be confirmed right now, so the backup waits until it can. Signing in again doesn't change this.

**Card C.** Extend the status to:

> Task stopped. Report saved. Message outcome uncertain: it may already have been sent. It won't be sent again automatically.

The answer key is unchanged. A3 and B3 test exactly what the new wording states, so they become real comprehension questions instead of questions about rules nobody was shown.

## Next

- If Matt accepts the changes, update note 44's cards and run them with **one person** who hasn't seen the notes. That is still the evidence note 44 asks for.
- The same lesson applies to the agent gateway's task screen: say what ends a grant, what reopening does, and what "uncertain" means, in the words a person will see at that moment.
