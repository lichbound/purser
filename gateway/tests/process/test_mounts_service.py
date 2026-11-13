"""D32-C3 on a real service: the operator maps a directory with purser-admin, and an
SDK agent over pinned TLS reads and writes a real file through its grant. Checked on
the files themselves and in the service's journal."""
import json

from test_service import Running, Client, enroll
from test_root_requests_service import pair


def test_an_agent_works_on_a_mapped_file(tmp_path, capsys):
    from purser import admin
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "plan.md").write_bytes(b"# Plan\n")
    (root / ".env").write_bytes(b"TOKEN=never\n")
    state = tmp_path / "service"
    s = Running(state).start()
    try:
        pair(s)  # matt is an enrolled person, so he can own the files
        assert admin.main(["--state", str(state), "mount", "add", "proj", str(root), "--owner", "matt"]) == 0
        added = json.loads(capsys.readouterr().out)
        assert added["added"] == ["proj:docs/plan.md"]  # the hidden file stays out
        grant = s.ok("root.issue", holder="matt", ops=["read", "write", "derive"], objects=["proj:docs/plan.md"],
                     expires_in=600)["grant"]
        inv = s.ok("root.invite", grant=grant, name="writer", ops=["read", "write"], objects=["proj:docs/plan.md"],
                   expires_in=300)
        identity = enroll(s.gateway, code=inv["code"], fingerprint=inv["certificate_sha256"])
        with Client.remote(identity) as agent:
            assert agent.read("proj:docs/plan.md").data == b"# Plan\n"
            assert agent.write("proj:docs/plan.md", b"# Plan\nStep 45 done.\n", expect_version=1, idem="w1") == 2
        assert (root / "docs" / "plan.md").read_bytes() == b"# Plan\nStep 45 done.\n"
        assert admin.main(["--state", str(state), "mount", "list"]) == 0
        assert json.loads(capsys.readouterr().out)["mounts"] == [
            {"mount": "proj", "path": str(root), "owner": "matt", "files": 1}]
        audit = [e for e in s.journal() if e["kind"] == "operator" and e.get("action") == "mount.add"]
        assert audit and audit[0]["owner"] == "matt" and audit[0]["path"] == str(root)
        assert s.op("mount.add", name="other", path="relative", owner="matt")["ok"] is False
    finally:
        s.stop()
