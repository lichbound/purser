"""D32-C5 through a running service (step 68): a person picks a folder and a count in the portal, and
the agent's MCP server adds real files there. Outcomes are read from the files themselves."""
import json
import subprocess
import sys

from test_connect_agent import decide
from test_first_person import act, first_device
from test_mcp import McpClient
from test_people_and_agents_service import NAME, connect, home  # noqa: F401
from test_service import GATEWAY


def test_an_agent_adds_files_to_the_folder_its_person_picked(home, tmp_path):  # noqa: F811
    s = home.start()
    tab, p, _ = first_device(home, s)
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    (root / "scripts" / "main.gd").write_text("extends Node\n" * 2000)  # longer than one read shows
    (root / "scripts" / "new.gd.bak").write_text("kept")
    out = subprocess.run([sys.executable, "-m", "purser.admin", "--state", str(s.state), "mount", "add", "game", str(root),
                          "--owner", "matt"], cwd=GATEWAY, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    c = tab.get("/api/connect").json()
    assert c["folders"] == ["game:", "game:scripts/"]
    access = {"ops": ["read", "write"], "objects": ["game:scripts/main.gd"], "writes": ["game:scripts/main.gd"],
              "budget": 0, "expires_in": 600, "creates": {"folder": "game:scripts/", "max": 2}}
    begin, finish = act(tab, p, "invite_agent", json.dumps({"agent": NAME, "access": access}))
    assert finish.status == 200, finish.body
    assert "Add files: at most 2, only in game:scripts/" in begin["display"]
    r, state = connect(tmp_path, finish.json()["invitation"]["connection"])
    assert r.returncode == 0, r.stderr
    [waiting] = tab.get("/api/pending").json()["pending"]
    assert waiting["first_access"] == "picked"
    assert "at most 2 new files, only in game:scripts/" in tab.get(f"/api/approval?id={waiting['approval']}").json()["display"]
    agent = McpClient(state, task=NAME)
    try:
        _, bad = agent.tool("create_document", object="game:scripts/ui/menu.gd", text="extends Control\n")
        assert bad and not (root / "scripts" / "ui").exists()  # nothing before the signature
        assert decide(tab, p, waiting["approval"]).status == 200
        assert agent.tool("purser_authority")[0]["creates"] == {"folder": "game:scripts/", "left": 2}
        made, bad = agent.tool("create_document", object="game:scripts/ui/menu.gd", text="extends Control\n", repeat=1)
        assert not bad and made["version"] == 1, made
        assert (root / "scripts" / "ui" / "menu.gd").read_text() == "extends Control\n"
        outcome, _ = agent.tool("check_outcome", operation_id=made["operation_id"])
        assert outcome["status"] == "accepted", outcome
        wrote, bad = agent.tool("write_document", object="game:scripts/ui/menu.gd", text="extends Panel\n", expect_version=1)
        assert not bad and (root / "scripts" / "ui" / "menu.gd").read_text() == "extends Panel\n", wrote
        refused, bad = agent.tool("create_document", object="game:scripts/new.gd.bak", text="mine")
        assert bad and refused["reason"] == "exists" and (root / "scripts" / "new.gd.bak").read_text() == "kept"
        refused, bad = agent.tool("create_document", object="game:project.godot", text="x")
        assert bad and refused["reason"] == "out_of_scope" and not (root / "project.godot").exists()
        first, _ = agent.tool("read_document", object="game:scripts/main.gd")
        rest, _ = agent.tool("read_document", object="game:scripts/main.gd", version=1, start=first["next_start"])
        assert first["text"] + rest["text"] == "extends Node\n" * 2000
    finally:
        agent.close()
