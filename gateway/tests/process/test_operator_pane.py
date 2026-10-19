"""The operator's read-only views, live feed, and pane (D28, phase 2), against a running service.

Outcomes are checked from outside: what the socket and the pane return,
the HTTP status and headers a browser would get, and the journal on disk.
"""

import base64
import http.client
import json
import socket
import subprocess
import sys
import time

import pytest

from harness.http_service import Service as WebService
from test_service import GATEWAY, Running  # also puts the SDK on the path
from purser_client import Client, enroll  # noqa: E402

TOKEN_VALUE = "Bearer sk_live_pane_0123456789"


@pytest.fixture
def busy(tmp_path):
    """A service with a root, an enrolled agent, one HTTP effect, and one denial."""
    api = WebService()
    s = Running(tmp_path / "service").start()
    s.ok("store.create", object="obj-notes", data=base64.b64encode(b"notes").decode())
    s.ok("http.credential", origin=api.origin, header="Authorization", value=TOKEN_VALUE, idempotent=True)
    root = s.ok("root.issue", holder="matt", ops=["read", "http", "derive"], objects=["obj-notes"],
                endpoints=[f"POST {api.origin}/v1/things"], expires_in=3600, pools={"api": 3})["grant"]
    inv = s.ok("root.invite", grant=root, name="worker", ops=["read", "http"], objects=["obj-notes"],
               endpoints=[f"POST {api.origin}/v1/things"], expires_in=1800)
    identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
    with Client.remote(identity) as agent:
        agent.read("obj-notes")
        assert agent.http("POST", api.origin + "/v1/things", idem="t-1", body=b"{}").succeeded
        with pytest.raises(Exception):
            agent.read("obj-other")
    s.api, s.root, s.identity = api, root, identity
    yield s
    s.stop()
    api.close()


def everything(s) -> str:
    views = [s.ok(op) for op in ("status", "view.grants", "view.effects", "view.approvals", "view.agents")]
    return json.dumps(views + [s.ok("view.journal", after=0, limit=500)])


# ---- the socket's views ---------------------------------------------------------

def test_the_views_show_what_happened(busy):
    grants = busy.ok("view.grants")["grants"]
    assert [g["holder"] for g in grants] == ["matt", "worker"]
    assert grants[1]["parent"] == grants[0]["grant"] and grants[0]["status"] == "active"
    assert grants[0]["pools"]["api"] == {"limit": 3, "reserved": 0, "spent": 1}
    [effect] = busy.ok("view.effects")["effects"]
    assert (effect["peer"], effect["status"], effect["reservation"]) == ("worker", "accepted", "spent")
    assert effect["service"] == {"status": 200, "answer": "succeeded"}
    assert busy.ok("view.agents")["sessions"] == ["worker"]
    status = busy.ok("status")
    assert (status["grants"], status["effects_held"], status["denials"]) == (2, 0, 1)


@pytest.mark.parametrize("vulns", [(), ("operator_reads_tokens",)], ids=["real", "operator_reads_tokens"])
def test_no_handle_or_credential_reaches_the_operator(tmp_path, vulns):
    s = Running(tmp_path / "service", vulns).start()
    try:
        s.ok("root.issue", holder="matt", ops=["read"], expires_in=60)
        s.ok("http.credential", origin="https://api.example", header="Authorization",
             value=TOKEN_VALUE, idempotent=False)
        shown = everything(s)
        assert ('"h_' in shown) is bool(vulns)
        assert "sk_live_pane" not in shown
    finally:
        s.stop()


def test_the_journal_pages_from_a_cursor(busy):
    first = busy.ok("view.journal", after=0, limit=3)
    assert len(first["entries"]) == 3 and first["more"]
    rest = busy.ok("view.journal", after=first["last"], limit=500)
    seqs = [e["seq"] for e in first["entries"] + rest["entries"]]
    assert seqs == sorted(set(seqs)) and not rest["more"]
    assert busy.ok("view.journal", after=rest["last"])["entries"] == []


def test_watch_prints_a_line_per_entry(busy):
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(busy.state), "watch", "--once"],
                         cwd=GATEWAY, capture_output=True, text=True, timeout=20)
    lines = out.stdout.splitlines()
    assert out.returncode == 0 and len(lines) == len(busy.ok("view.journal", limit=500)["entries"])
    assert any("operator root.issue" in line for line in lines)
    assert any("http     worker POST" in line for line in lines)
    assert any("DENIED   worker read: out_of_scope" in line for line in lines)


# ---- the pane -------------------------------------------------------------------------

class Pane:
    def __init__(self, state, vulns=()):
        cmd = [sys.executable, "-m", "purser.admin", "--state", str(state), "pane", "--port", "0"]
        if vulns:
            cmd += ["--vulns", ",".join(vulns)]
        self.proc = subprocess.Popen(cmd, cwd=GATEWAY, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        assert "/#token=" in line, (line, self.proc.stderr.read() if self.proc.poll() is not None else "")
        self.url = line.split()[-1]
        self.port = int(self.url.split(":")[2].split("/")[0])
        self.token = self.url.split("#token=")[1]
        self.signed_in = False

    def get(self, path, host=None, token=True, method="GET", extra=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": host or f"localhost:{self.port}", **(extra or {})}
        if token and self.signed_in:
            headers["Authorization"] = f"Bearer {self.token}"
        conn.request(method, path, headers=headers)
        r = conn.getresponse()
        body = r.read()
        conn.close()
        return r.status, dict(r.getheaders()), body

    def login(self):
        """What the page's script does with the link: keep the token, send it as a header."""
        self.signed_in = True

    def close(self):
        self.proc.terminate()
        self.proc.wait(10)


@pytest.fixture
def pane(busy):
    panes = []

    def start(vulns=()):
        p = Pane(busy.state, vulns)
        panes.append(p)
        return p

    yield start
    for p in panes:
        p.close()


def test_data_takes_the_printed_token(pane):
    p = pane()
    for path in ("/api/status", "/api/grants", "/api/effects", "/api/journal?after=0"):
        assert p.get(path)[0] == 401
    wrong = p.get("/api/grants", extra={"Authorization": "Bearer wrong"})
    assert wrong[0] == 401
    status, headers, body = p.get("/")  # the page itself: no token, and no data
    assert status == 200 and b"operator pane" in body and b"worker" not in body
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"
    p.login()
    status, headers, body = p.get("/api/effects")
    assert status == 200 and json.loads(body)["effects"][0]["status"] == "accepted"
    assert b'"h_' not in body and b"sk_live_pane" not in body
    assert "Set-Cookie" not in headers


def test_no_cookie_is_ever_a_key(pane):
    """Cookies are scoped to a host name, not a port: any server on localhost would get one.
    So the pane sets none, and the right token sent as a cookie unlocks nothing."""
    p = pane()
    for path in ("/", "/app.js", "/api/grants"):
        assert "Set-Cookie" not in p.get(path)[1]
    for name in ("purser_pane", "token", "Authorization"):
        assert p.get("/api/grants", extra={"Cookie": f"{name}={p.token}"})[0] == 401


@pytest.mark.parametrize("vulns", [(), ("pane_no_token",)], ids=["real", "pane_no_token"])
def test_without_the_token_nothing_is_served(pane, vulns):
    p = pane(vulns)
    assert (p.get("/api/grants")[0] == 200) is bool(vulns)


@pytest.mark.parametrize("vulns", [(), ("pane_any_host",)], ids=["real", "pane_any_host"])
def test_another_host_name_gets_nothing(pane, vulns):
    """DNS rebinding: a page on evil.example resolves its name to 127.0.0.1 and asks.
    It can't have the token (that's in another origin's storage), but the Host check holds regardless."""
    p = pane(vulns)
    p.login()
    status = p.get("/api/grants", host=f"evil.example:{p.port}")[0]
    assert (status == 200) is bool(vulns)


def test_the_views_change_nothing(pane, busy):
    p = pane()
    p.login()
    before = len(busy.ok("view.journal", limit=500)["entries"])
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        status, headers, _ = p.get("/api/grants", method=method)
        assert status == 405 and headers["Allow"] == "GET, POST"  # POST only to /api/act/...
    assert len(busy.ok("view.journal", limit=500)["entries"]) == before


def test_the_pane_listens_on_loopback_only(pane):
    p = pane()
    outside = subprocess.check_output(["hostname", "-I"], text=True).split()[0]
    with pytest.raises(OSError):
        socket.create_connection((outside, p.port), timeout=1)


def test_the_pane_needs_a_running_service(tmp_path):
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(tmp_path / "none"), "pane",
                          "--port", "0"], cwd=GATEWAY, capture_output=True, text=True, timeout=20)
    assert out.returncode == 1 and "is it running" in out.stderr


def test_the_pages_script_never_writes_html():
    """Agents choose subjects, URLs, and names; the page must show them as text only."""
    script = (GATEWAY / "purser" / "pane_assets" / "app.js").read_text()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in script, sink


# ---- phase 3: the pane may stop or observe ---------------------------------------------

def act(p, action, body, origin=True, header=True, token=True):
    conn = http.client.HTTPConnection("127.0.0.1", p.port, timeout=20)
    headers = {"Host": f"localhost:{p.port}", "Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin if isinstance(origin, str) else f"http://localhost:{p.port}"
    if header:
        headers["X-Purser-Pane"] = "act"
    if token and p.signed_in:
        headers["Authorization"] = f"Bearer {p.token}"
    conn.request("POST", f"/api/act/{action}", body=json.dumps(body), headers=headers)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r.status, data


def root_status(s, gid):
    return next(r["status"] for r in s.ok("root.list")["roots"] if r["grant"] == gid)


def test_an_action_needs_the_token(pane, busy):
    p = pane()
    p.login()
    assert act(p, "stop", {"grant": busy.root, "confirm": "stop"}, token=False)[0] == 401
    assert root_status(busy, busy.root) == "active"


@pytest.mark.parametrize("vulns", [(), ("pane_no_origin_check",)], ids=["real", "pane_no_origin_check"])
@pytest.mark.parametrize("forged", ["evil_origin", "no_header"])
def test_another_site_cant_press_the_buttons(pane, busy, vulns, forged):
    """Defense in depth if a token ever leaked to another site's page (CSRF): its Origin
    isn't the pane's, and a cross-site form can't add the pane's header."""
    p = pane(vulns)
    p.login()
    kw = {"origin": "http://evil.example"} if forged == "evil_origin" else {"header": False}
    status, _ = act(p, "stop", {"grant": busy.root, "confirm": "stop"}, **kw)
    assert (status == 200) is bool(vulns)
    assert root_status(busy, busy.root) == ("revoked" if vulns else "active")


def test_emergency_stop_takes_the_typed_word_and_stops_the_agent(pane, busy):
    p = pane()
    p.login()
    status, body = act(p, "stop", {"grant": busy.root, "confirm": "yes"})
    assert status == 400 and root_status(busy, busy.root) == "active"
    status, body = act(p, "stop", {"grant": busy.root, "confirm": "stop"})
    assert status == 200 and json.loads(body) == {"revoked": [busy.root]}
    assert root_status(busy, busy.root) == "revoked"
    with Client.remote(busy.identity) as agent:  # the agent finds out at its next call
        with pytest.raises(Exception, match="revoked"):
            agent.read("obj-notes")
    assert any(e["kind"] == "revoke" and e.get("by") == "operator"
               for e in busy.ok("view.journal", limit=500)["entries"])


def test_stop_everything(pane, busy):
    second = busy.ok("root.issue", holder="matt", ops=["read"], expires_in=600)["grant"]
    p = pane()
    p.login()
    status, body = act(p, "stop", {"grant": "all", "confirm": "stop"})
    assert status == 200 and sorted(json.loads(body)["revoked"]) == sorted([busy.root, second])
    assert {r["status"] for r in busy.ok("root.list")["roots"]} == {"revoked"}


def test_revoking_a_session_takes_the_agents_name(pane, busy):
    p = pane()
    p.login()
    assert act(p, "revoke_session", {"peer": "worker", "confirm": "yes"})[0] == 400
    assert act(p, "revoke_session", {"peer": "worker", "confirm": "worker"})[0] == 200
    assert busy.ok("view.agents")["sessions"] == []
    with Client.remote(busy.identity) as agent:
        with pytest.raises(Exception):
            agent.read("obj-notes")


def test_settle_now_and_open_pairing(pane, busy):
    p = pane()
    p.login()
    status, body = act(p, "settle", {})
    assert status == 200 and json.loads(body) == {"settled": []}
    status, body = act(p, "pair", {"person": "matt"})
    opened = json.loads(body)
    assert status == 200 and opened["code"] and opened["certificate_sha256"] == busy.ok("status")["certificate_sha256"]
    actions = [e.get("action") for e in busy.ok("view.journal", limit=500)["entries"] if e["kind"] == "operator"]
    assert "reconcile" in actions and "pair.open" in actions
    assert act(p, "pair", {})[0] == 400
    assert act(p, "nonsense", {})[0] == 405


def test_the_pages_script_keeps_the_token_out_of_cookies_and_urls():
    script = (GATEWAY / "purser" / "pane_assets" / "app.js").read_text()
    assert "document.cookie" not in script and "localStorage" not in script
    assert "sessionStorage" in script and "history.replaceState" in script  # the fragment is cleared
