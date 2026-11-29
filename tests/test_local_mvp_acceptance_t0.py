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
    with pytest.raises(local.AcceptanceBlocked, match="INCOMPLETE_REPORT"):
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
