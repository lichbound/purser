"""D30 account scope, policy, exact effects and durable shared budgets."""
import base64
import hashlib
import json
from pathlib import Path
import shutil

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from purser import display
from purser.accounts import MAX_POOL, legacy_name
from purser.broker import Broker, Denied
from purser.clock import VirtualClock
from purser.journal import Journal
from purser.receiver import FakeReceiver, LostAck
from purser.remote import approval_message
from purser.store import VersionedStore
from test_http import api
from test_mail_evidence import lab, config, TO


def office(tmp_path, vulns=()):
    return Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
                  db_path=tmp_path / "broker.db", vulnerabilities=vulns)


def add(b, api, name="matt/api", **kw):
    defaults = {"header": "Authorization"}
    if name.startswith("service/"):
        defaults.update(policy={"people": "everyone", "ops": ["http"],
                                "endpoints": [f"POST {api.origin}/"]}, budget=10)
    defaults.update(kw)
    b.account_add(name, "http", {"origin": api.origin}, "Bearer synthetic-" + name, **defaults)
    return name


def root(b, api, owner="matt", accounts=()):
    return b.issue_root(owner, ops={"http", "derive"}, endpoints={f"POST {api.origin}/"},
                        accounts=accounts, expires_in=100, pools={"grant-pool:" + owner: 10})


def send(b, api, handle, owner="matt", account=None, idem="a1", path="/echo-auth"):
    return b.http_send(owner, handle, method="POST", url=api.origin + path, body=b"{}",
                       account=account, idem=idem)


def test_http_requires_an_account_even_with_endpoint_authority(tmp_path, api):
    b = office(tmp_path)
    handle = root(b, api)
    with pytest.raises(Denied, match="out_of_scope"):
        send(b, api, handle)
    assert api.log == []
    assert b.pool("grant-pool:matt").spent == b.pool("grant-pool:matt").reserved == 0


@pytest.mark.parametrize("vulns", [(), ("account_ignore_owner",)])
def test_person_account_owner_and_unknown_have_same_denial(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api)
    if not vulns:
        with pytest.raises(Denied, match="out_of_scope"):
            root(b, api, "bob", [name])
        handle = root(b, api, "bob")
        reasons = []
        for candidate in (name, "matt/unknown"):
            with pytest.raises(Denied) as exc:
                send(b, api, handle, "bob", candidate)
            reasons.append((exc.value.code, exc.value.reason))
        assert reasons[0] == reasons[1] == ("denied", "out_of_scope")
    else:
        handle = root(b, api, "bob", [name])
        assert send(b, api, handle, "bob", name)["status"] == "accepted"
    assert bool(api.log) is bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("account_unnamed_person",)])
def test_person_account_must_be_named_in_grant(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api)
    handle = root(b, api)
    if vulns:
        assert send(b, api, handle, account=name)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            send(b, api, handle, account=name)
    assert bool(api.log) is bool(vulns)


@pytest.mark.parametrize("operation", ["derive", "invite"])
@pytest.mark.parametrize("vulns", [(), ("account_widen",)])
def test_derive_and_invitation_only_narrow_accounts(tmp_path, api, operation, vulns):
    b = office(tmp_path, vulns)
    first, other = add(b, api), add(b, api, "matt/other")
    handle = root(b, api, accounts=[first])
    bounds = dict(ops=["http"], expires_in=50, endpoints=[f"POST {api.origin}/"], accounts=[other])
    def widen():
        if operation == "derive":
            b.register_peer("worker")
            return b.derive("matt", handle, for_peer="worker", **bounds)
        invitation = b.invite("matt", handle, name="worker", **bounds)
        key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return b.redeem_invite(invitation["code"], key)["handle"]
    if vulns:
        child = widen()
        assert send(b, api, child, "worker", other)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            widen()
    assert bool(api.log) is bool(vulns)


@pytest.mark.parametrize("control,policy,owner,path", [
    ("account_ignore_people", {"people": ["matt"], "ops": ["http"], "endpoints": ["/"]}, "bob", "/echo-auth"),
    ("account_ignore_ops", {"people": "everyone", "ops": [], "endpoints": ["/"]}, "matt", "/echo-auth"),
    ("account_ignore_endpoints", {"people": "everyone", "ops": ["http"], "endpoints": ["/allowed"]}, "matt", "/echo-auth"),
])
@pytest.mark.parametrize("vulnerable", [False, True])
def test_service_policy_controls_exact_request(tmp_path, api, control, policy, owner, path, vulnerable):
    b = office(tmp_path, [control] if vulnerable else [])
    policy = {**policy, "endpoints": [f"POST {api.origin}{p}" for p in policy["endpoints"]]}
    name = add(b, api, "service/api", policy=policy)
    handle = root(b, api, owner)
    if vulnerable:
        assert send(b, api, handle, owner, name, path=path)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            send(b, api, handle, owner, name, path=path)
    assert bool(api.log) is vulnerable


@pytest.mark.parametrize("vulns", [(), ("account_unshared_budget",)])
def test_service_budget_is_shared_across_people_and_restart(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api, "service/api", budget=1)
    matt, bob = root(b, api), root(b, api, "bob")
    assert send(b, api, matt, account=name)["status"] == "accepted"
    b.db.close()
    b = office(tmp_path, vulns)
    b.register_peer("bob")
    if vulns:
        assert send(b, api, bob, "bob", name)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="budget_exhausted"):
            send(b, api, bob, "bob", name)
    assert len(api.effects()) == (2 if vulns else 1)
    pool = b.pool("account:" + name)
    assert (pool.reserved, pool.spent) == (0, 0 if vulns else 1)


@pytest.mark.parametrize("vulns", [(), ("account_implicit_budget",)])
def test_new_service_account_requires_an_explicit_budget(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    if vulns:
        name = add(b, api, "service/api", budget=None)
        assert b.pool("account:" + name).limit == MAX_POOL
        assert send(b, api, root(b, api), account=name)["status"] == "accepted"
    else:
        with pytest.raises(ValueError, match="explicit finite budget"):
            add(b, api, "service/api", budget=None)
        assert b.accounts.get("service/api") is None
        assert b.pool_or_none("account:service/api") is None
    assert bool(api.log) is bool(vulns)


def test_resolution_uses_named_account_then_service_and_refuses_ambiguity(tmp_path, api):
    b = office(tmp_path)
    person, service = add(b, api), add(b, api, "service/api")
    named, fallback = root(b, api, accounts=[person]), root(b, api, "bob")
    first = send(b, api, named)
    second = send(b, api, fallback, "bob")
    assert [r["headers"]["authorization"] for r in api.log] == ["Bearer synthetic-" + person, "Bearer synthetic-" + service]
    assert b.status(first["decision"])[0]["account"] == person
    assert b.status(second["decision"])[0]["account"] == service
    add(b, api, "service/other")
    with pytest.raises(Denied, match="out_of_scope"):
        send(b, api, fallback, "bob", idem="ambiguous")
    # Explicitly selecting an eligible service resolves ambiguity.
    assert send(b, api, fallback, "bob", service, idem="explicit")["status"] == "accepted"
    assert send(b, api, fallback, "bob") == second  # A retry keeps its original binding.
    assert len(api.effects()) == 3


@pytest.mark.parametrize("vulns", [(), ("account_skip_recheck",)])
def test_policy_change_after_connect_blocks_handoff(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api, "service/api")
    handle = root(b, api)
    b.on("send.connected", lambda _: b.account_policy(name, {"people": "everyone", "ops": [], "endpoints": []}))
    if vulns:
        assert send(b, api, handle, account=name)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            send(b, api, handle, account=name)
    assert bool(api.log) is bool(vulns)
    assert b.pool("account:" + name).reserved == 0


@pytest.mark.parametrize("vulns", [(), ("account_unbound_fingerprint",)])
def test_same_id_cannot_switch_accounts(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    first, other = add(b, api), add(b, api, "matt/other")
    handle = root(b, api, accounts=[first, other])
    original = send(b, api, handle, account=first)
    if vulns:
        assert send(b, api, handle, account=other) == original
    else:
        with pytest.raises(Denied, match="replay_mismatch"):
            send(b, api, handle, account=other)
    assert len(api.effects()) == 1


@pytest.mark.parametrize("vulns", [(), ("account_unbound_fingerprint",)])
def test_approval_signs_the_account_actually_used(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    first, other = add(b, api), add(b, api, "matt/other")
    key = Ed25519PrivateKey.generate()
    b.register_human("matt", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    parent = root(b, api, accounts=[first, other])
    b.register_peer("agent")
    child = b.derive("matt", parent, for_peer="agent", ops=["http"], endpoints=[], expires_in=50)
    args = {"method": "POST", "url": api.origin + "/echo-auth", "body": b"{}", "account": first}
    aid = b.approval_request("agent", child, "http.send", args)["approval"]
    shown = b.approval_show("matt", parent, aid)
    assert "Account: " + first in shown["display"]
    digest = display.digest(shown["display"])
    signature = key.sign(approval_message(aid, "http.send", shown["fingerprint"], digest, True))
    b.approval_decide("matt", parent, aid, True, signature, digest)
    def attack():
        return b.http_send("agent", child, **{**args, "account": other}, idem="approved", approval=aid)
    if vulns:
        assert attack()["status"] == "accepted"
        assert api.log[0]["headers"]["authorization"] == "Bearer synthetic-" + other
    else:
        with pytest.raises(Denied, match="approval_mismatch"):
            attack()
    assert bool(api.log) is bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("account_public_auth",)])
def test_mail_import_binds_owner_preserves_source_and_records_account(tmp_path, lab, vulns):
    cfg = config(lab)
    source = lab.tmp / "mail.json"
    b = office(tmp_path, vulns)
    imported = b.account_import_mail(source, "matt")
    assert imported == {"account": "matt/icloud-mail", "source_retained": True, "interim": True}
    assert source.exists()
    assert (cfg["password"] in json.dumps(b.accounts.views() + b.journal.entries)) is bool(vulns)
    handle = b.issue_root("matt", ops={"send"}, recipients={TO}, accounts=[imported["account"]], expires_in=100)
    assert b.mail_send("matt", handle, to=[TO], subject="Synthetic account mail", body="Hello", idem="mail-1") == "accepted"
    did = b.decision_for(handle, "mail-1")
    assert b.status(did)[0]["account"] == imported["account"]
    # Older clients compare this content summary exactly to recover an effect.
    assert b.status(did)[0]["mail"] == {
        "to": [TO], "cc": [], "bcc": [], "subject": "Synthetic account mail",
        "body_sha256": hashlib.sha256(b"Hello").hexdigest(), "attachments": [],
    }
    assert lab.smtp.messages[0]["to"] == sorted([TO, cfg["from"]])
    b.db.close()
    assert (cfg["password"].encode() in (tmp_path / "broker.db").read_bytes()) is bool(vulns)
    assert (cfg["username"].encode() in (tmp_path / "broker.db").read_bytes()) is bool(vulns)


def test_mail_service_policy_uses_the_same_shared_pool(tmp_path, lab):
    config(lab)
    b = office(tmp_path)
    name = "service/mail"
    b.account_import_mail(lab.tmp / "mail.json", "service", "mail",
                          policy={"people": "everyone", "ops": ["send"], "endpoints": []}, budget=1)
    roots = {p: b.issue_root(p, ops={"send"}, recipients={TO}, expires_in=100) for p in ("matt", "bob")}
    assert b.mail_send("matt", roots["matt"], to=[TO], subject="One", body="Hello", idem="m1") == "accepted"
    with pytest.raises(Denied, match="budget_exhausted"):
        b.mail_send("bob", roots["bob"], to=[TO], subject="Two", body="Hello", idem="m2")
    assert len(lab.smtp.messages) == 1 and b.pool("account:" + name).spent == 1


@pytest.mark.parametrize("era", ["step24", "step27", "step32", "step33"])
def test_legacy_http_migration_preserves_policy_and_window(tmp_path, era):
    source = Path(__file__).parent / "fixtures" / ("state-" + era)
    shutil.copy(source / "broker.db", tmp_path / "broker.db")
    b = office(tmp_path)
    name = legacy_name("https://api.example")
    account = b.accounts.get(name)
    assert account.owner == "service" and account.legacy and account.policy["people"] == "everyone"
    assert b.pool(account.pool).limit == MAX_POOL
    assert b._credential("https://api.example", name).value == "Bearer old-fixture-secret"
    assert account.idempotent and account.window is None


def test_account_window_and_reconciliation_never_switch_to_fallback(tmp_path, api):
    b = office(tmp_path)
    name = add(b, api, idempotent=True, window=5)
    add(b, api, "service/fallback", idempotent=True, window=100)
    handle = root(b, api, accounts=[name])
    transmit = b.http.transmit
    def lose(conn, req, cred, key):
        waiter = transmit(conn, req, cred, key)
        def wait():
            waiter()
            raise LostAck("synthetic lost account reply")
        return wait
    b.http.transmit = lose
    assert send(b, api, handle)["status"] == "uncertain"
    b.http.transmit = transmit
    b.clock.advance(5)
    assert b.reconcile() == []
    assert len(api.effects()) == 1 and len(api.log) == 1
    assert b.pool("grant-pool:matt").reserved == 1
    assert b.pool("account:service/fallback").spent == 0


@pytest.mark.parametrize("vulns", [(), ("redact_current_credential",)])
def test_every_retry_credential_version_redacts_a_cached_answer(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api, "service/api", idempotent=True, window=100)
    handle = root(b, api)
    transmit = b.http.transmit
    def lost_before(conn, *args):
        conn.close()
        raise LostAck("synthetic no provider receipt")
    b.http.transmit = lost_before
    assert send(b, api, handle, account=name)["status"] == "uncertain"
    assert api.log == []
    middle = "Bearer synthetic-middle-retry-version-35"
    b.account_rotate(name, middle)
    def lost_after(conn, *args):
        waiter = transmit(conn, *args)
        def wait():
            waiter()
            raise LostAck("synthetic lost retry answer")
        return wait
    b.http.transmit = lost_after
    assert b.reconcile() == [] and len(api.effects()) == 1
    b.account_rotate(name, "Bearer synthetic-final-retry-version-35")
    b.http.transmit = transmit
    assert b.reconcile()[0]["status"] == "accepted"
    did = b.decision_for(handle, "a1")
    response = b._http_exchange(did)["response"]
    assert (middle.encode() in base64.b64decode(response["body"])) is bool(vulns)
    assert len(api.effects()) == 1 and len(api.log) == 2
    assert [v for (v,) in b.db.execute("SELECT version FROM http_credential_uses WHERE decision=? ORDER BY version", (did,))] == [1, 2, 3]


def test_locked_upgrade_retries_legacy_mail_auth_conversion(tmp_path, lab):
    from purser import migrations
    from purser.locker import FileBackend, Locker
    from purser.smtp import SmtpReceiver
    import sqlite3
    cfg = config(lab)
    path = tmp_path / "broker.db"
    db = sqlite3.connect(path, isolation_level=None)
    backend = FileBackend(tmp_path)
    migrations.migrate(db, path, migrations=migrations.MIGRATIONS[:3], locker_backend=backend)
    Locker(db, backend).rotate("mail:legacy", cfg["password"])
    db.close()
    key_path = tmp_path / "locker.kek"
    original = key_path.read_bytes()  # This test's own synthetic wrapper.
    key_path.unlink()
    def restart():
        return Broker(VersionedStore(), SmtpReceiver(cfg), VirtualClock(), Journal(), db_path=path)
    b = restart()
    assert not b.locker.status()["available"]
    assert b.accounts.get("service/legacy-mail").auth_schema == 1
    b.db.close()
    key_path.write_bytes(original)
    key_path.chmod(0o600)
    b = restart()
    assert b.accounts.get("service/legacy-mail").auth_schema == 2
    handle = b.issue_root("matt", ops={"send"}, recipients={TO}, expires_in=100)
    assert b.mail_send("matt", handle, to=[TO], subject="Recovered", body="Hello", idem="recovered") == "accepted"
    assert len(lab.smtp.messages) == 1


def test_step34_http_replays_keep_original_ids_and_account(tmp_path, api):
    import http.client
    import sqlite3
    from urllib.parse import urlsplit
    from purser.http_tool import HttpClient
    source = Path(__file__).parent / "fixtures/state-step34"
    state = tmp_path / "state"
    shutil.copytree(source, state)
    (state / "locker.kek").chmod(0o600)
    info = json.loads((state / "http.json").read_text())
    with sqlite3.connect(state / "broker.db") as db:
        instance = json.loads(db.execute("SELECT value FROM meta WHERE key='instance'").fetchone()[0])
    class LabRoute(HttpClient):
        def connect(self, request):
            # Synthetic api.example state is routed only to the independent
            # loopback provider. Production's TLS routing is unchanged.
            conn = http.client.HTTPConnection("127.0.0.1", urlsplit(api.origin).port, timeout=2)
            conn.connect()
            return conn
    b = Broker(VersionedStore(), FakeReceiver(), VirtualClock(), Journal(),
               db_path=state / "broker.db", http_client=LabRoute())
    b.register_peer("api-agent")
    for label, body in (("accepted", b"accepted"), ("held", b"held")):
        repeated = b.http_send("api-agent", info["handle"], method="POST", url="https://api.example/echo-auth",
                               body=body, idem="http-" + label)
        assert repeated == info[label]
    assert api.log == []
    assert (b.pool("policy:http-fixture").reserved, b.pool("policy:http-fixture").spent) == (1, 1)
    assert b.reconcile()[0]["decision"] == info["held"]["decision"]
    assert len(api.effects()) == 1
    assert api.log[0]["idem"] == "purser-" + instance + "-" + info["held"]["decision"]
    assert b._http_exchange(info["held"]["decision"])["account"] == legacy_name("https://api.example")
    assert (b.pool("policy:http-fixture").reserved, b.pool("policy:http-fixture").spent) == (0, 2)


@pytest.mark.parametrize("vulns", [(), ("account_ignore_people",)])
def test_pending_invitation_rechecks_account_policy_at_redemption(tmp_path, api, vulns):
    b = office(tmp_path, vulns)
    name = add(b, api, "service/api", policy={"people": ["matt"], "ops": ["http"], "endpoints": [f"POST {api.origin}/"]})
    handle = root(b, api, accounts=[name])
    invitation = b.invite("matt", handle, name="worker", ops=["http"], expires_in=50, endpoints=[f"POST {api.origin}/"])
    b.account_policy(name, {"people": ["bob"], "ops": ["http"], "endpoints": [f"POST {api.origin}/"]})
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if vulns:
        child = b.redeem_invite(invitation["code"], key)["handle"]
        assert send(b, api, child, "worker", name)["status"] == "accepted"
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            b.redeem_invite(invitation["code"], key)
        assert not b.db.execute("SELECT 1 FROM sessions WHERE peer='worker'").fetchone()
    assert bool(api.log) is bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("migrate_without_transaction",)])
def test_account_migration_failure_rolls_back_its_whole_schema(tmp_path, vulns):
    import sqlite3
    from purser import migrations
    shutil.copy(Path(__file__).parent / "fixtures/state-step34/broker.db", tmp_path / "broker.db")
    path = tmp_path / "broker.db"
    db = sqlite3.connect(path, isolation_level=None)
    before = list(db.iterdump())
    def failed(c):
        migrations.MIGRATIONS[3][2](c)
        raise RuntimeError("synthetic disk failure after account conversion")
    steps = migrations.MIGRATIONS[:3] + [(4, "injected failure", failed)]
    with pytest.raises(RuntimeError, match="synthetic disk failure"):
        migrations.migrate(db, path, vulns, migrations=steps)
    assert migrations.version(db) == 3
    assert (list(db.iterdump()) != before) is bool(vulns)
    assert bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='accounts'").fetchone()) is bool(vulns)
    db.close()


@pytest.mark.parametrize("vulns", [(), ("account_ambiguous_fallthrough",)])
def test_two_named_accounts_at_one_origin_never_fall_back_to_a_service(tmp_path, api, vulns):
    # D30-C2: a grant naming two credentials for the origin is ambiguous.
    b = office(tmp_path, vulns)
    first, second, service = add(b, api), add(b, api, "matt/api-2"), add(b, api, "service/api")
    handle = root(b, api, accounts=[first, second])
    if vulns:
        assert send(b, api, handle)["status"] == "accepted"
        assert api.log[0]["headers"]["authorization"] == "Bearer synthetic-" + service
    else:
        with pytest.raises(Denied, match="out_of_scope"):
            send(b, api, handle)
        assert api.log == []
    assert send(b, api, handle, account=second, idem="explicit")["status"] == "accepted"
    assert api.log[-1]["headers"]["authorization"] == "Bearer synthetic-" + second
