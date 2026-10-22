# 30. Trusted input, confirmations, and lock

> **Suitability review 2026-10-21:** Partial fit: exact approval display and input. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Develops G2 and G4 in [the threat model](../design/13-threat-model.md). It preserves the decided session rule: lock keeps the session open and running work may continue; logout and shutdown end it. Concrete secure-input and hardware mechanisms remain unselected.

## What a confirmation must establish

A sensitive confirmation needs four independent facts:

| Fact | Required evidence |
|---|---|
| Who approved | Fresh authentication of the principal permitted to approve this effect |
| What was approved | An immutable normalized effect, object/version, target, and consequences |
| Where approval happened | A trusted presentation and input path, with an observed approval event |
| Whether it still applies | Current policy, epoch, single-use status, lifetime, and commit conditions |

A click in an app is not this evidence. An unlocked session is not fresh authentication. A security key's presence assertion is not proof that the person read the displayed consequences. Each can be useful, but the trusted system must bind the whole approval transaction.

Group A execution stays in the trusted human workflow. An agent can prepare the transaction; it cannot receive a reusable ticket to complete a family of owner actions later.

## A secure surface within the trusted base

Recommended mechanism contract:

1. A protected system surface presents the exact action, requesting principal/program, affected objects, and irreversible consequences.
2. A secure-attention operation enters that surface through an input path ordinary apps cannot intercept or synthesize.
3. The compositor prevents other apps from covering, capturing, or changing the protected content. Accessibility and remote-control routes cannot inject its approval event.
4. A fresh authenticator assertion binds a challenge to the transaction identity, principal, epoch, and expiry.
5. The trusted approval component issues a single-use, effect-specific record. The executor rechecks it at the actual commit.

This is a requirement for an implementation. A special color, lock icon, or ordinary fullscreen window is not evidence that the surface is protected.

The chip may protect signing keys while the core supplies trusted presentation. Do not imply that the chip independently knows what the person saw unless the chosen hardware really provides that binding. If the core or display/input firmware is malicious, this path may fail; G8 remains explicit.

An authenticated owner may approve through a separately trusted registered device if the remote protocol establishes the same facts. Ordinary remote desktop input must not be relabeled as a local human authentication event. Consent for observing the person at a managed machine still belongs to that affected person.

For the stronger private-task profile, [note 52](52-private-output-in-the-human-interface.md) adds output-policy checks to capture and accessible-text routes. A valid observation grant/consent is necessary but does not silently declassify every restricted surface.

## New devices are not automatically people

Recommended default: quarantine new external input interfaces until accepted through an already trusted route. Composite devices are checked by interface; accepting storage does not accept an added keyboard or network interface.

The permission view names the device, interfaces, connection, and permitted roles. An app or operator cannot enroll a new device as trusted human input simply to feed a confirmation. Device enrollment follows owner policy and the appropriate authenticated human route; it does not give the device owner authority.

Device descriptors are labels, not proof of identity. Linux's USB authorization documentation warns that gadget devices can forge descriptors and device information. Authorization is relevant prior art, but a product-name allowlist alone is insufficient. See [the kernel's USB authorization documentation](https://docs.kernel.org/usb/authorization.html).

For devices without cryptographic identity, trust has a weaker basis: explicit acceptance, connection continuity, and the chosen physical-security assumptions. Reconnection, a changed interface set, or a changed topology may require review. The design must not claim that this proves a genuine keyboard rather than an attacker copying its identity.

An already accepted malicious keyboard can still enter ordinary commands. Fresh authentication limits sensitive actions only while the authenticator and protected path remain trustworthy. Captured credentials or a stolen authenticator create separate exposure; enrollment is not a universal defense against hostile hardware.

## Do not strand the owner during input failure

If the only accepted keyboard fails, the owner needs a registered recovery route: for example a second authenticated device or a specified local recovery environment. That route must show the concrete enrollment or recovery action and cannot become an unauthenticated "trust every port" switch.

Initial setup is also a trust bootstrap. State which built-in inputs, display, firmware, and setup environment are assumed trustworthy. An offline recovery code typed into a hostile keyboard may be copied; code possession does not repair the input channel.

The exact fallback is open. Offering an unexplained bypass is worse than acknowledging that a particular configuration cannot safely recover its input path.

## DMA and passthrough need another boundary

Accepting input reports is different from allowing a device to access host memory. The platform must specify memory isolation for DMA-capable devices, controller and firmware trust, and whether any passthrough bypasses it.

Default-deny an unsupported direct-memory or raw-device path for ordinary apps and guests. A visible owner-authorized experimental escape can be recorded, but the affected isolation guarantee no longer applies. Device authorization policy does not replace the hardware and driver boundary.

## A support grant belongs to a session and surface

Remote observation and input control are separate rights. Bind each to the affected person's session, permitted windows or display surfaces, operator identity, duration, and a visible stop action.

On user switching, revoke or pause access to surfaces belonging to the newly active user until that user's required consent exists. A whole-display recording cannot quietly include another person's session or protected confirmation. When that boundary cannot be enforced, pause the recording.

Synthetic input must retain its origin through the system. It may operate the approved application within its support scope. It cannot create a picked-authority proof or a fresh local authentication by clicking the trusted picker or confirmation. A separately authenticated remote human acts as their own principal, within their own rights.

These conditions also apply to automation and accessibility bridges. A broad control grant cannot erase the distinction between a person selecting an object and software manufacturing that selection.

## Lock is deliberately weaker than power-off

The default locked state continues already authorized work. That means some plaintext, process memory, object access, or background key domains may remain available. Lock cannot honestly promise the same cryptographic secrecy as a shutdown that releases no data keys.

Recommended first behavior: block new trusted picks, new consent, and actions requiring fresh authentication; keep only otherwise valid running operations. Recheck grant expiry, session maximum age, and revocation as usual.

Dropping unused file keys is an optional later improvement, not a complete physical defense. If a live master key can derive them again, deleting cached child keys alone does not establish unavailability. Hardware key release and broker behavior need a concrete analysis.

An optional stricter lock profile could pause sensitive work and reduce usable key domains while leaving session identity open. It must describe what remains in memory and what resumes on authentication. Sleep and hibernate behavior is still open; this note does not silently choose their session semantics.

## Evidence needed

Try a fake confirmation window, app-generated secure-attention input, a newly attached keyboard interface, forged device descriptors, remote clicking of a picker, capture during user switching, replay of a completed approval, and substitution of an effect after its preview.

Check both denial and a valid authenticated operation. A screenshot that looks convincing does not prove input isolation, and a logged authentication event does not prove that the correct effect was approved.
