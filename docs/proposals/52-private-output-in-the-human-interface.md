# 52. Private task output in the human interface

> **Suitability review 2026-10-21:** Research only: private output across the UI. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Develops the stronger G12 domain in [note 28](28-retained-output-restrictions.md) through display, capture, clipboard, and accessible text. It is outside the baseline claim of the first service experiment. No compositor, viewer, or transfer enforcement has been implemented.

The recommendation: private output may be shown to the authorized person through a compatible viewer, while machine-readable copies retain their restrictions. Seeing the result must not silently give every capture or clipboard receiver a free output route.

## The display is an authorized recipient

A private task's output policy should name permitted kinds of recipients, including local presentation to the affected person through the trusted display path. Otherwise "only send to Accountant" would incorrectly imply that the person cannot inspect their own result.

The compatible viewer needs valid object/session access and a context whose output routes meet the task policy. A general app with unrelated unrestricted output is not automatically compatible merely because it can render a file. [Note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) supplies the separate-context requirement.

The display path delivers information to a human. The system cannot make that person forget it or prevent manual retyping, a photograph, or another physical observation outside its enforcement boundary. This proposal constrains machine routes; it does not claim complete control of human knowledge or every physical/covert channel.

```mermaid
flowchart LR
    T[Private task result] --> V[Compatible viewer]
    V --> H[Authorized local human display]
    V --> C[Capture or accessible-text gate]
    C -->|Compatible receiver| R[Restricted recipient context]
    C -->|Incompatible receiver| X[Hide or deny restricted content]
    T --> S[Trusted exact release]
    S --> D[Chosen version and recipient]
```

The arrows are required logical boundaries, not a tested rendering architecture. The restriction itself never gives an expired task fresh permission to read or display.

## Screen observation needs both permissions

An operator's screen-observation grant and the affected person's consent permit the declared capture workflow. They do not automatically remove every visible private task's output policy.

The compositor/capture boundary must check both the observation authority and each affected surface's recipient compatibility. For an incompatible recipient, hide or deny restricted content and state that the output policy caused the omission. Do not imply that ordinary screen consent silently authorized broader disclosure.

A deliberately permitted release can instead name a specific result/version and recipient. Live screen sharing has future changing contents, so it is not equivalent to an immutable report release. A broader live-surface declassification rule would need explicit scope, lifetime, and owner/user conditions; it remains **Open** here.

Apply the same boundary to window thumbnails, previews, screenshot APIs, remote desktops, recorded video, and shared render buffers. Blocking one capture method while another exposes the same pixels would not establish the claim.

If manual and restricted content share a surface and the enforcer cannot separate them reliably, conservatively restrict the whole surface. That can reduce support or sharing usefulness. Fine-grained pixel provenance is not assumed.

## Clipboard, drag, and local files

Copying private task text or an image creates another machine-readable representation. Keep its domain restriction through the clipboard/drag object, saved file, recipient process, and any later output. A new filename or MIME type cannot erase it.

A normal paste can proceed to a compatible context under current authority. Sharing outside that boundary needs the trusted release route: selected immutable content/version, actual recipient at the supported precision, and the consequence shown under current policy. The same deliberate share action can supply the selection and release; another routine authentication step is not the recommended default unless policy requires it.

The receiver may be an app rather than an exact network endpoint. If that app has broad output and the enforcer cannot bind its eventual web destination, show the actual broader recipient choice. Do not label it "only this website" without the browser's trusted finer contract.

An agent cannot trigger this release by synthesizing input or placing a claimed human receipt in the clipboard. Existing ordinary picked-file uploads remain the accepted route; this stronger private-domain case adds a protected release meaning, not semantic content approval.

## Accessibility is an actual data route

A screen reader, text-extraction interface, or speech tool may receive content without capturing pixels. It needs the appropriate human-interface permission and a compatible receiving context. A generic accessibility label cannot waive private-output restrictions or manufacture human confirmation.

Local presentation to the person can be a permitted endpoint, including audio under the declared device/audience assumptions. Sending text or audio to an outside processing service needs its own permitted destination/release. This does not promise that nobody physically nearby can hear it.

The concept must preserve useful access without granting every assistive process unrestricted screen text, injection, and network output. Whether that works with real assistive workloads remains an important compatibility/usability question. No accessibility test has been performed.

## Printing and export

A print or removable-media export is another recipient/effect under group C. It needs current object access, the named output route, quantities where applicable, and the domain release/compatibility condition. Once printed or exported, the local store cannot recall it.

The trusted surface can combine ordinary selection with an exact authorized release. Do not give the assistant a standing print/export right because the person released one result. Other copies and later results retain their restrictions.

## What a first private-result workflow should say

The task view can show the result and its allowed destinations. A compatible viewer opens it locally. Copy/share exposes the actual supported recipient and release consequence. Remote support may show that this surface is hidden by its private-output rule.

Do not say "this file cannot leak." The defendable stronger claim, once mechanisms exist, is that the enumerated machine routes preserve the domain ceiling unless a permitted trusted release occurs. Known human information, external recipient behavior, compromised enforcers, and unclosed routes remain outside that claim.

This is more demanding than simple current grant enforcement. It may justify a deliberately restricted native private-task viewer before general app sharing. That is a conceptual recommendation, not a selected implementation.

## Paper cases and later evidence

Try a screenshot, window thumbnail, clipboard paste into an unrestricted browser, drag into a public cache, accessible-text extraction, remote support, print, and a changed rendering surface. Include a compatible local reader and one exact human release as positive cases.

Observe the actual receiver bytes/pixels, not only grant metadata. An intentional omitted capture/clipboard check must make the forbidden copy visible. If a route cannot preserve the policy, disable it within this stronger profile or state that the profile's guarantee is unsupported.

These extend the retained-output experiment in note 28. They do not belong to a claimed passing baseline service test, and a network-only restriction would not establish them.
