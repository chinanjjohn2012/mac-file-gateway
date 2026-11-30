"""SAFE T0: native body candidate with a real authenticated TCP/SDK transport.

No real Python/Pipenv/Go child; all raw child observations here are fake.
"""
import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import time

import httpx2
import pytest

from gateway.lbe_worker import LbeWorker
from test_lbe_mvp_apply_t0 import mvp
from tools import local_mvp_acceptance as local


def fake_result(plan):
    return LbeWorker._base(plan, status="exited", executed=True, exit_code=0,
                           timed_out=False, may_run=True,
                           output={"stdout": "SAFE T0 substitute",
                                   "stderr": "", "output_complete": True,
                                   "pipe_reader_finished": True})


def test_local_native_body_auth_on_real_tcp_t0(mvp, monkeypatch, tmp_path):
    make, root, *_ = mvp
    service = make()
    token = "t0_" + "a" * 40
    reached = []
    dispatch = []
    observations = []
    calls = []
    original = service.invoke_exec

    def veto(*args, **kwargs):
        pytest.fail("LOCAL SAFE T0 must never start a real child")

    def spy(*args, **kwargs):
        dispatch.append(args[:3])
        return original(*args, **kwargs)

    def worker(self, plan, **kwargs):
        reached.append(plan)
        if plan.requested_argv[:2] == ("go", "build"):
            (root / "go-project/bin/app").write_bytes(str(len(reached)).encode())
        return fake_result(plan)

    monkeypatch.setattr(subprocess, "Popen", veto)
    monkeypatch.setattr(service, "invoke_exec", spy)
    monkeypatch.setattr(LbeWorker, "run", worker)

    async def run(port):
        async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}",
                                      trust_env=False, timeout=10) as http:
            valid = local.request(local.CASES[0])
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "run_command", "arguments": valid}}
            for headers in ([], [("Authorization", "Bearer wrong")],
                            [("Authorization", "Bearer " + token)] * 2):
                for path, body in (("/run", valid), ("/mcp", rpc)):
                    denied = await http.post(path, json=body, headers=headers)
                    assert denied.status_code == 401
                    assert denied.json() == {"error": "unauthorized"}
            assert not dispatch and not reached
        # Correct credentials do not waive the ordinary Workspace or exact-six gates.
        async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}",
                                      headers={"Authorization": "Bearer " + token},
                                      trust_env=False, timeout=10) as http:
            from mcp.client.session import ClientSession
            from mcp.client.streamable_http import streamable_http_client
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp",
                                              http_client=http) as (reader, writer):
                async with ClientSession(reader, writer) as sdk:
                    await sdk.initialize()
                    await sdk.list_tools()
                    for invalid, status, code in (
                        ({**valid, "workspace": "absent"}, 404, "workspace_not_found"),
                        ({**valid, "cwd": "go-project",
                          "argv": ["go", "test", "./another"]}, 403, "command_not_allowed"),
                    ):
                        denied = await http.post("/run", json=invalid)
                        assert denied.status_code == status and denied.json()["error"] == code
                        reply = await sdk.call_tool("run_command", invalid)
                        assert reply.is_error and reply.structured_content == {"error": code}
            assert not reached
            dispatch.clear()
        assert await local.six_body(
            service, root, port, token,
            before_case=lambda *row: calls.append(row),
            record=lambda k, v: observations.append((k, v)),
            deadline=time.monotonic() + 2700) == 18

    try:
        with local.loopback(service, token) as port:
            asyncio.run(asyncio.wait_for(run(port), timeout=35))
        assert calls == [("SIX", c.name, mode) for c in local.CASES for mode in local.ROUTES]
        assert len(reached) == len(dispatch) == 18
        assert sum(k == "six_result" for k, _ in observations) == 18
        assert sum(k == "go_output" for k, _ in observations) == 3
        assert [p.requested_argv for p in reached] == [c.argv for c in local.CASES for _ in local.ROUTES]
    finally:
        service.close()


def test_receipts_never_overwrite_or_claim_native(tmp_path):
    target = tmp_path / "report"
    writer = local.ReceiptWriter(target)
    writer.record("six_result", {"fake": True})
    with pytest.raises(FileExistsError):
        local.ReceiptWriter(target)
    with pytest.raises(local.AcceptanceBlocked, match="SIX_RECEIPT_SEQUENCE"):
        writer.finish("OBSERVATIONS_COMPLETE")
    writer.finish("BLOCKED")
    data = json.loads((target / "summary.json").read_text())
    assert data["native_acceptance"] == "NOT_ASSESSED"
    assert data["status"] == "BLOCKED"
    for line in (target / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((target / name).read_bytes()).hexdigest() == digest
    with pytest.raises(local.AcceptanceBlocked):
        writer.record("six_result", {})


def test_entry_is_nonoperative_and_does_not_import_product():
    entry = Path(__file__).parents[1] / "tools/local_mvp_acceptance.sh"
    result = subprocess.run(["/bin/bash", str(entry)], capture_output=True, text=True)
    assert result.returncode == 78
    assert "LOCAL_NATIVE_NOT_AUTHORIZED" in result.stderr
    result = subprocess.run(["/bin/bash", str(entry), "--plan"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "NOT_QUALIFIED / NATIVE_NOT_RUN" in result.stdout


def test_failed_or_truncated_original_result_refused():
    from types import SimpleNamespace
    case = local.CASES[0]
    plan = SimpleNamespace(workspace="a", cwd=case.cwd, requested_argv=case.argv,
                           effective_argv=case.effective, runner=case.runner,
                           runner_project=case.cwd, planned_go_output=None,
                           planned_script_sha256=None, planned_pipfile_sha256=None)
    owner = {"unavailable": False, "closing": False, "reserved_slots": 0,
             "running_direct_children": 0}
    good = fake_result(plan)
    local.check_result(case, good, owner)
    for bad in ({"exit_code": 1}, {"exit_code": False}, {"stdout_truncated": True},
                {"output_complete": False}, {"pipe_reader_finished": False},
                {"status": "timed_out"}):
        with pytest.raises(local.AcceptanceBlocked):
            local.check_result(case, {**good, **bad}, owner)
    with pytest.raises(local.AcceptanceBlocked):
        local.check_result(case, good, {**owner, "reserved_slots": 1})
    with pytest.raises(local.AcceptanceBlocked):
        local.budget(time.monotonic() + 299)


def event(tmp_path, **kw):
    root = tmp_path / "events"
    root.mkdir(mode=0o700, exist_ok=True)
    grant = {"run_id": "a"*32, "attempt": 1, "host_id": "SYNTHETIC-T0",
             "uid": 501, "product_head": local.PRODUCT_HEAD,
             "product_tree": local.PRODUCT_TREE, "design_blob": local.DESIGN_BLOB,
             "design_sha256": local.DESIGN_SHA256, "design_parent_blob": local.DESIGN_PARENT_BLOB,
             "design_parent_sha256": local.DESIGN_PARENT_SHA256,
             "control_head": "b"*40, "control_tree": "c"*40, "input_lock_sha256": "d"*64}
    grant.update(kw.pop("grant_overrides", {}))
    return local.LocalEvent(root, grant, kw.pop("observed", grant),
                            expires_at=kw.pop("expires_at", time.time()+4800),
                            preflight_started=time.monotonic(), **kw)


def test_event_consumed_before_case_and_never_resumes(tmp_path):
    one = event(tmp_path)
    assert one.journal.records()[0]["kind"] == "consumed"
    with pytest.raises(FileExistsError):
        event(tmp_path)
    one.before_case("SIX", "S1", "Direct")
    with pytest.raises(local.AcceptanceBlocked, match="WRONG_OR_REPEATED_CASE"):
        one.before_case("SIX", "S1", "Direct")
    with pytest.raises(local.AcceptanceBlocked):
        one.before_case("SIX", "S1", "REST")
    one.stop()
    with pytest.raises(FileExistsError):
        event(tmp_path)


def test_event_requires_exact_identity_and_fresh_scope(tmp_path):
    with pytest.raises(local.AcceptanceBlocked, match="RUN_IDENTITY_MISMATCH"):
        event(tmp_path, observed={})
    with pytest.raises(local.AcceptanceBlocked, match="RUN_EXPIRED"):
        event(tmp_path, expires_at=time.time()-1)
    one = event(tmp_path)
    (one.directory / "REVOKED").touch()
    with pytest.raises(local.AcceptanceBlocked, match="REVOKED"):
        one.before_case("SIX", "S1", "Direct")


@pytest.mark.parametrize("changes,reason", [
    ({"design_blob": local.DESIGN_PARENT_BLOB}, "WRONG_CONTRACT"),
    ({"design_sha256": "0"*64}, "WRONG_CONTRACT"),
    ({"design_parent_blob": "0"*40}, "WRONG_CONTRACT"),
    ({"design_parent_sha256": "0"*64}, "WRONG_CONTRACT"),
    ({"uid": 0}, "INVALID_RUN_IDENTITY"),
    ({"uid": -1}, "INVALID_RUN_IDENTITY"),
])
def test_event_rejects_wrong_composite_or_root_claim_before_consume(tmp_path, changes, reason):
    with pytest.raises(local.AcceptanceBlocked, match=reason):
        event(tmp_path, grant_overrides=changes)
    assert list((tmp_path / "events").iterdir()) == []


def test_event_receipts_bind_both_exact_designs(tmp_path):
    one = event(tmp_path)
    binding = one.journal.records()[0]["value"]["identity"]
    one.stop()
    summary = json.loads((one.report.directory / "summary.json").read_text())
    expected = {"design_blob": local.DESIGN_BLOB,
                "design_sha256": local.DESIGN_SHA256,
                "design_parent_blob": local.DESIGN_PARENT_BLOB,
                "design_parent_sha256": local.DESIGN_PARENT_SHA256}
    for key, value in expected.items():
        assert binding[key] == summary[key] == value


def test_six_phase_cannot_advance_on_count_only_or_drift(tmp_path):
    one = event(tmp_path)
    one.before_case("SIX", "S1", "Direct")
    one.report.record("six_result", {"case": "S1", "route": "Direct"})
    with pytest.raises((local.AcceptanceBlocked, KeyError)):
        one.before_case("SIX", "S1", "REST")
    assert one.stopped and one.phase == "SIX"
    with pytest.raises(FileExistsError):
        event(tmp_path)


def test_go_artifact_hash_does_not_use_atime_and_rejects_link(tmp_path):
    path = tmp_path / "app"
    path.write_bytes(b"synthetic executable output, never executed")
    assert local.artifact_identity(path)["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    alias = tmp_path / "alias"
    alias.symlink_to(path)
    with pytest.raises(local.AcceptanceBlocked, match="UNSAFE_GO_OUTPUT"):
        local.artifact_identity(alias)


def _synthetic_receipt(case, route):
    from types import SimpleNamespace
    plan = SimpleNamespace(workspace="a", cwd=case.cwd, requested_argv=case.argv,
                           effective_argv=case.effective, runner=case.runner,
                           runner_project=case.cwd, planned_go_output=None,
                           planned_script_sha256=None, planned_pipfile_sha256=None)
    owner = {"unavailable": False, "closing": False, "reserved_slots": 0,
             "running_direct_children": 0}
    return {"case": case.name, "route": route, "result": fake_result(plan), "owner": owner}


def test_event_advances_only_after_exact_persisted_six_receipts(tmp_path):
    one = event(tmp_path)
    for case in local.CASES:
        for route in local.ROUTES:
            one.before_case("SIX", case.name, route)
            one.report.record("six_result", _synthetic_receipt(case, route))
            if case.name == "S6":
                one.report.record("go_output", {"route": route, "before": None,
                                                 "after": {"size": 1, "sha256": "T0"}})
    one.enter_mixed()
    assert one.phase == "MIXED"
    assert one.journal.records()[-1]["value"]["six_receipt_sha256"] == one.six_hash
    one.before_case("MIXED", "S1", "Direct")
    with pytest.raises(local.AcceptanceBlocked):
        one.finish()  # No MIXED evidence: not a completed event.
    assert one.stopped
    with pytest.raises(FileExistsError):
        event(tmp_path)


def test_missing_previous_receipt_stops_before_next_row(tmp_path):
    one = event(tmp_path)
    one.before_case("SIX", "S1", "Direct")
    with pytest.raises(local.AcceptanceBlocked, match="SIX_RECEIPT_SEQUENCE"):
        one.before_case("SIX", "S1", "REST")
    assert one.stopped


def test_orchestration_never_builds_mixed_when_six_fails(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    one = event(tmp_path)
    closed = []
    service = SimpleNamespace(close=lambda: closed.append("SIX"))
    @contextmanager
    def listener(*args):
        yield 12345
    async def failed(*args, **kwargs):
        kwargs["before_case"]("SIX", "S1", "Direct")
        raise local.AcceptanceBlocked("T0_SIX_FAILURE")
    monkeypatch.setattr(local, "loopback", listener)
    monkeypatch.setattr(local, "six_body", failed)
    def forbidden_mixed():
        pytest.fail("MIXED may not start after SIX failure")
    with pytest.raises(local.AcceptanceBlocked, match="T0_SIX_FAILURE"):
        local.run_bodies(one, service, tmp_path, forbidden_mixed, tmp_path, tmp_path, "unused")
    assert closed == ["SIX"]
    assert one.phase == "STOPPED"
    assert json.loads((one.report.directory / "summary.json").read_text())["status"] == "BLOCKED"


def test_preflight_requires_metadata_only_consent():
    entry = Path(__file__).parents[1] / "tools/local_mvp_acceptance.sh"
    result = subprocess.run(["/bin/bash", str(entry), "--preflight"],
                            capture_output=True, text=True)
    assert result.returncode == 78
    assert "metadata-only consent required" in result.stderr
    assert "TOOL_CANDIDATE" not in result.stdout


def _prepared_six(tmp_path):
    root = tmp_path.resolve() / "fixtures"
    root.mkdir(mode=0o700)
    paths = local.prepare_fixture_sources(root, "SIX")
    pip = paths.workspace / "py-pipenv"
    (pip / "Pipfile").write_text("[packages]\n")
    (pip / "Pipfile.lock").write_text("{}")
    (pip / ".venv/bin").mkdir(parents=True)
    (pip / ".venv/bin/python").write_bytes(b"INERT T0")
    (pip / ".venv/bin/python").chmod(0o700)
    return root, paths


def test_fresh_fixture_factory_real_service_t0(tmp_path, mvp, monkeypatch):
    _, _, _, _, bin_dir = mvp
    root, paths = _prepared_six(tmp_path)
    one = event(tmp_path)
    tools = {n: str(bin_dir / n) for n in ("python", "pipenv", "go")}
    seen = []
    def verify(p, t, phase):
        assert p == paths and t == tools and phase == "SIX"
        seen.append(phase)
    def forbidden(*args, **kwargs):
        pytest.fail("fixture construction must not spawn")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    service = local.open_fixture_service(one, root, "SIX", tools, verify_inputs=verify)
    try:
        assert seen == ["SIX"]
        assert service.info()["exec_policy"]["available"] is True
        assert (paths.private / "exec-state/owner.lock").is_file()
        with pytest.raises(local.AcceptanceBlocked, match="FIXTURE_STATE_ALREADY_EXISTS"):
            local.open_fixture_service(one, root, "SIX", tools, verify_inputs=verify)
        assert service.invoke_exec("a", "py-direct", ["python", "-m", "pytest", "-q"],
                                   timeout_seconds=120, dry_run=True)["executed"] is False
    finally:
        service.close()


@pytest.mark.parametrize("mutation", ["extra", "changed", "symlink", "old-state", "wrong-phase"])
def test_factory_refuses_before_new_state(tmp_path, mvp, monkeypatch, mutation):
    _, _, _, _, bin_dir = mvp
    root, paths = _prepared_six(tmp_path)
    one = event(tmp_path)
    tools = {n: str(bin_dir / n) for n in ("python", "pipenv", "go")}
    if mutation == "extra":
        (paths.workspace / "py-direct/sitecustomize.py").write_text("UNREVIEWED")
    elif mutation == "changed":
        (paths.workspace / "py-direct/src/example.py").write_text("ANSWER=0")
    elif mutation == "symlink":
        (paths.workspace / "py-direct/alias.py").symlink_to(paths.workspace / "py-direct/src/example.py")
    elif mutation == "old-state":
        paths.private.mkdir(mode=0o700)
        (paths.private / "sentinel").write_text("preserve")
    else:
        one.phase = "MIXED"
    def forbidden(*args, **kwargs):
        pytest.fail("invalid fixture must not reach source hook or child")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    with pytest.raises(local.AcceptanceBlocked):
        local.open_fixture_service(one, root, "SIX", tools, verify_inputs=forbidden)
    assert not paths.runtime.exists()
    if mutation == "old-state":
        assert (paths.private / "sentinel").read_text() == "preserve"
    else:
        assert not paths.private.exists()


def test_prepare_fixture_preserves_existing_phase(tmp_path):
    root = tmp_path.resolve() / "fixtures"
    root.mkdir(mode=0o700)
    paths = local.prepare_fixture_sources(root, "MIXED")
    with pytest.raises(FileExistsError):
        local.prepare_fixture_sources(root, "MIXED")
    assert (paths.workspace / "py-direct/safe.txt").read_text() == "INITIAL\n"
    assert not paths.private.exists()
    assert not paths.runtime.exists()
