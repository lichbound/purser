"""Mail facts taken only from the coordinator's authenticated status.get reply."""


SOURCE = "Purser journal through coordinator status.get"


def mail_facts(entries, decision, lookup=None):
    outcomes = [e for e in entries if e.get("kind") == "outcome" and e.get("decision") == decision]
    outcome = outcomes[-1] if outcomes else {"status": "uncertain"}
    status = outcome["status"]
    answers = [e for e in entries if e.get("kind") == "mail_answer" and e.get("decision") == decision]
    fact = {"status": status, "source": SOURCE}
    if answers and isinstance(answers[-1].get("receipt"), str):
        fact.update(receipt=answers[-1]["receipt"], receipt_source=SOURCE)
    if status == "accepted":
        if outcome.get("evidence") == "mailbox_copy":
            fact.update(evidence="mailbox_copy", settlement="settled by the provider's copy")
        elif "receipt" in fact:
            fact["settlement"] = "accepted by the mail server's reply"
    if status in {"uncertain", "in_flight"}:
        fact.update(reservation="held", waiting=waiting_for_mail(lookup),
                    lookup_source="operator display metadata" if lookup is not None else "unavailable from Purser",
                    recovery="Bosun never resends; only the gateway's own evidence settles this send")
    return fact


def waiting_for_mail(lookup=None):
    if lookup is False:
        return "no lookup available"
    if lookup is True:
        return "waiting for the provider's copy"
    return "waiting for the provider's copy (lookup availability unavailable from Purser)"
