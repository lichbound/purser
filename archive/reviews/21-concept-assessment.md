# 21. Concept assessment

Reviewed 2026-10-02 after the authority, evaluator, service, and prototype packets. **Proposed assessment.** This is a judgment about the design hypothesis, not evidence that an operating system implements it.

The concept is worth continuing as a focused systems-design project. Its strongest contribution is a consistent rule for authority when software acts: explicit scope, lifetime, provenance, and a check that survives a service handoff. The owner/user model, reversible changes, and consent surfaces give that rule a product context. The first convincing result would be one hostile service path that enforces it.

## Why the direction is credible

The core mechanisms have precedents. The 2010 Capsicum paper demonstrates capability-oriented confinement added to UNIX interfaces and applied to existing applications. This supports the feasibility of capability mechanisms on a conventional substrate; it does not validate this project's lifecycle, provenance, or service protocol. [Capsicum paper](https://www.cl.cam.ac.uk/research/security/capsicum/papers/2010usenix-security-capsicum-website.pdf).

The XDG FileChooser portal gives sandboxed applications access to files the person selects. Its documented persistence across sessions differs from this project's session-bound default. The precedent supports picking as an access-granting interaction, while leaving Fourth OS's expiry and forwarding rules to prove. [FileChooser documentation](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html).

seL4's documentation explicitly distinguishes a verified kernel from a secure whole system and names assumptions about hardware, boot, and configuration. That supports treating the trusted base and its configuration as part of this project's argument, rather than expecting a kernel choice to settle it. [seL4 FAQ](https://sel4.systems/About/FAQ.html).

**Inference:** these precedents make the mechanisms credible ingredients. The value and feasibility of combining them into one usable platform remain this project's hypothesis.

## What holds together

| Design choice | Value | What must still be established |
|---|---|---|
| Owner, operator, user, and software authority are distinct | Makes delegation and managed-device control explicit | A bounded operator envelope cannot be bypassed through maintenance or updates |
| Picking and standing grants are different authority origins | Ordinary use can remain simple while background reach stays visible | Recent files, editing, helper transfer, and compatibility work without ambient access |
| Runtime authority and installed state have separate lifetimes | A held app can preserve work without extending background grants | The resource manager rechecks live dependencies, including already-open handles |
| Request approval is separate from mechanical execution | Software can prepare useful work without becoming the approver | Exact confirmation, replay protection, and atomic effect ordering |
| Local rollback and external effects have different promises | Avoids pretending an undo can recall a disclosure or purchase | Users can understand completed, cancelled, and unknown external outcomes |

These choices form a coherent design direction. Their usefulness depends on the implementation and everyday workflows, not merely on consistent terminology.

## Where confidence is lower

**Owner control versus user protection.** An owner who can replace the trusted core or firmware can potentially replace consent checks. The current defensible promise is that the trusted system does not permit silent owner policy grants over human interface objects. Stronger protection against a hostile replacement core needs an independent trust boundary. G8 in note 13 records this.

**Every privileged route must participate.** A file picker, helper process, backup service, mail service, compatibility runtime, recovery component, and update mechanism can each become a way around the model. A service declaration that it enforces grants is a trust statement, not a test result. The practical question is whether the system can keep those trusted routes small enough to review.

**Scope permits misuse inside scope.** A correctly attributed email to an approved recipient can still disclose the wrong information. Quantity and destination limits reduce damage but do not establish good judgment. The design has to present this honestly; it cannot claim to solve prompt injection's semantic consequences generally.

**Recovery and time are cross-cutting requirements.** A recoverable hardware-bound authority key is plausible as a requirement for replacing authority, but encrypted data recovery needs separate key material. Time uncertainty affects grants, queues, rate limits, and waiting periods. Neither can be resolved by adding another policy field.

**The usability burden may move rather than disappear.** Finite grants and scoped access can produce renewal work, app incompatibility, and pressure to grant whole folders. The collapse rule is a good test, but ordinary workflows must demonstrate it. The narrow/broad boundary and kept access remain important product questions.

The later packets sharpen three further limits: [retained private copies](../../docs/proposals/28-retained-output-restrictions.md) need more than a simultaneous-grant check; [offline recovery currentness](../../docs/proposals/33-authority-state-and-freshness.md) cannot be proved by an old self-contained backup; and [selective undo](../../docs/proposals/36-audit-and-selective-undo.md) must preserve intervening human work. These do not make bounded access control useless. They make lifetime confidentiality, globally unique authority, and lossless undo separate claims requiring separate mechanisms.

The renewed pass also specifies [mixed tool/task authority](../../docs/proposals/41-authority-contexts-and-human-intent.md): a narrow assistant needs isolation from its host app's unrelated manual handles. [Crash accounting](../../docs/proposals/40-crash-and-consumption-contract.md) exposes an availability cost when a possible external attempt cannot safely be refunded. Both strengthen the case for proving one bounded workflow before claiming a general desktop.

## What the concept should claim

**Proposed positioning:** Fourth OS explores a platform where permitted system changes and software authority are explicit, bounded, revocable, and attributable. Routine person-directed work should remain ordinary; autonomous reach should be visible and limited.

The earlier premise that incumbents are structurally unable to adopt these mechanisms is not established. Capsicum is evidence that capability mechanisms can be introduced into an existing UNIX model. A stronger case for this project is the integration and consistency of its rules, demonstrated on concrete workflows. Comparative novelty should be researched separately.

The owner-held break-authority framing remains useful for discussing control, but it should not carry a technical impossibility argument about other operating systems. The dated incumbent snapshot in note 01 also remains unverified context.

## Continue by buying evidence

The service experiment in note 20 is the most useful implementation milestone once Matt chooses to leave the conceptual stage. Its tests need actual confinement, independent observation, and deliberately vulnerable controls. A model that passes its own API checks is useful design work but cannot establish resistance to a process that bypasses those APIs.

Before a general desktop, demonstrate three ordinary workflows: editing and reopening a document, unattended backup across logout, and an assistant task that crosses a service boundary and is revoked. Each should expose scope and recovery choices without turning routine work into a queue of approvals.

**Recommendation:** continue the bounded design and experiment. Let enforcement and workflow results determine the later ambition. A research demonstrator would already be a worthwhile outcome; a general-purpose OS adds substantial compatibility, hardware, and product work whose feasibility is not established by this packet.

[The enforcement map](../../docs/proposals/34-enforcement-and-evidence-map.md) names the trusted responsibility and evidence needed for each claim. The current state is specified on paper; accepted design decisions are not implementation results.
