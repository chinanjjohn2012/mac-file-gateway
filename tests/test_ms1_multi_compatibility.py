"""Keep the MS1 local-approval boundary when composing Multi-Workspace Exec."""

from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import pytest
import uvicorn

from gateway import multi_cli, sensitive_grants
from gateway.core import GatewayError
from gateway.workspaces import WorkspaceService
from gateway.workspaces_config import read_workspace_config


@pytest.fixture
def multi_config(tmp_path, monkeypatch):
    control = tmp_path / "config"
    control.mkdir(mode=0o700)
    workspaces = {}
    for workspace_id, parent in (("north", "left"), ("south", "right")):
        root = tmp_path / parent / "project"
        (root / "src").mkdir(parents=True)
        workspaces[workspace_id] = {
            "root": str(root.resolve()),
            "write": {"enabled": True, "paths": ["src"]},
        }
    config = control / "gateway.json"
    config.write_text(json.dumps({"schema_version": 2, "workspaces": workspaces}))
    config.chmod(0o600)
    monkeypatch.setattr(sensitive_grants, "default_grants_path",
                        lambda: control / "sensitive-grants.json")
    monkeypatch.setattr(sensitive_grants, "default_socket_path",
                        lambda: pytest.fail("test must not use an approval socket"))
    return config


@pytest.fixture
def cli_events(monkeypatch):
    events = []
    real_close = WorkspaceService.close

    def use_fake_listener(_approvals):
        events.append("listener.create")
        return SimpleNamespace(
            start=lambda: events.append("listener.start"),
            close=lambda: events.append("listener.close"),
        )

    def close_workspace_service(service):
        events.append("service.close")
        return real_close(service)

    monkeypatch.setattr(sensitive_grants, "ApprovalListener", use_fake_listener)
    monkeypatch.setattr(WorkspaceService, "close", close_workspace_service)
    return events


@pytest.mark.parametrize("server_fails", [False, True], ids=["normal", "exception"])
def test_approval_listener_closes_before_workspaces(
    multi_config, cli_events, monkeypatch, server_fails,
):
    def serve(_app, **_options):
        cli_events.append("uvicorn.run")
        if server_fails:
            raise RuntimeError("test server failure")

    monkeypatch.setattr(uvicorn, "run", serve)
    args = SimpleNamespace(config=str(multi_config), http_only=True, check=False)
    if server_fails:
        with pytest.raises(RuntimeError, match="test server failure"):
            multi_cli.run_multi(args)
    else:
        assert multi_cli.run_multi(args) == 0

    assert cli_events == [
        "listener.create", "listener.start", "uvicorn.run",
        "listener.close", "service.close",
    ]


def test_check_never_opens_an_approval_listener(multi_config, cli_events, monkeypatch):
    monkeypatch.setattr(uvicorn, "run",
                        lambda *_args, **_kwargs: pytest.fail("check must not serve"))

    assert multi_cli.run_multi(SimpleNamespace(
        config=str(multi_config), http_only=True, check=True,
    )) == 0
    assert cli_events == ["service.close"]


def test_same_basename_workspaces_keep_approval_grants_separate(multi_config, monkeypatch):
    announced = {}
    monkeypatch.setattr(sensitive_grants, "announce_pending", announced.__setitem__)
    service = WorkspaceService(read_workspace_config(str(multi_config)),
                               config_dir=multi_config.parent)
    try:
        approvals = sensitive_grants.ApprovalService()
        for gateway in service.gateways():
            approvals.register(gateway)

        path = "src/auth.py"
        source = 'def fixture_header():\n    return {"Authorization": "Bearer no-match"}\n'
        with pytest.raises(GatewayError) as pending:
            service.invoke("north", "create_file", path, source, dry_run=False)
        assert pending.value.code == "sensitive_content"
        assert pending.value.details["rule_id"] == "CREDENTIAL_HARD"
        pending_id = pending.value.details["pending_id"]
        token = announced[pending_id]
        assert approvals.show(pending_id, token)["workspace"] == "north"
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        granted = approvals.approve(pending_id, expires_at, path, True, token)
        assert granted["grant_count"] == 1

        applied = service.invoke("north", "create_file", path, source, dry_run=False)
        assert applied["applied"] is True
        with pytest.raises(GatewayError) as blocked:
            service.invoke("south", "create_file", path, source, dry_run=False)
        assert blocked.value.code == "sensitive_content"
        assert blocked.value.details["rule_id"] == "CREDENTIAL_HARD"
        assert {
            entry["id"]: entry["sensitive_grants"]["grant_count"]
            for entry in service.list_workspaces()["workspaces"]
        } == {"north": 1, "south": 0}
    finally:
        service.close()
