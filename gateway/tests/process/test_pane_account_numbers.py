"""The pane must display SQLite-sized budgets without JavaScript rounding."""
import json
import pytest
from test_service import Running
from test_operator_pane import Pane


@pytest.mark.parametrize("vulnerable", [False, True])
def test_account_budget_is_exact_in_browser_json(tmp_path, vulnerable):
    service = Running(tmp_path / "service").start()
    pane = None
    try:
        maximum = 9223372036854775807
        service.ok("account.add", name="service/exact", kind="http", config={"origin": "https://test.invalid"},
                   header="Authorization", credential="synthetic-exact-budget", budget=maximum,
                   policy={"people": "everyone", "ops": ["http"], "endpoints": ["POST https://test.invalid/"]})
        assert service.ok("view.accounts")["accounts"][0]["pool"]["limit"] == maximum
        pane = Pane(service.state, ["pane_rounded_budgets"] if vulnerable else [])
        pane.login()
        status, _, body = pane.get("/api/accounts")
        assert status == 200
        actual = json.loads(body)["accounts"][0]["pool"]["limit"]
        assert actual == (maximum if vulnerable else str(maximum))
        _, _, journal = pane.get("/api/journal")
        event = next(e for e in json.loads(journal)["entries"] if e["kind"] == "account")
        assert event["budget"] == (maximum if vulnerable else str(maximum))
    finally:
        if pane: pane.close()
        service.stop()
