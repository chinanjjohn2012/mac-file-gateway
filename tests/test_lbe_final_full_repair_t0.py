"""Consolidated FULL-review regressions; disposable T0 only.

All Exec launch boundaries are trapped or faked. Real Git is restricted to
an independently authorized fresh tmp_path repository; no DEV004 resources.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import fcntl
import os
import subprocess
import threading

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from gateway.core import GatewayError
from gateway.exec_state import ExecStateStore
from gateway.lbe_direct_owner import DirectChildOwner, LbeOwnerError
from gateway.lbe_mvp_tools import MvpTrustedTools
from gateway.lbe_native_launcher import make_trusted_lbe_launcher
from gateway.lbe_plan import prepare_lbe_work_plan
from gateway.lbe_worker import LbeNoChildStarted, LbeWorker, LbeWorkerError
from gateway.mcp_multi import _exec_error_result
from gateway.workspaces import ActiveRuntimeInventory, WorkspaceService
from gateway.workspaces_config import parse_workspace_config
from test_lbe_mvp_apply_t0 import mvp
from test_lbe_pipe_drain import create, fake_pipes, WaitableFakeOriginal
from test_multi_exec_f1 import _f1_real_tcp_listener

ARGS = {"workspace": "a", "cwd": "py-direct",
        "argv": ["python", "-m", "pytest", "-q"], "dry_run": False}


def _deny_spawn(*_args, **_kwargs):
    pytest.fail("SAFE T0 attempted a native Exec child")


def _service(mvp, workspaces, *, git=False):
    _, _, private, *_ = mvp
    return WorkspaceService(
        parse_workspace_config({
            "schema_version": 2,
            "server": {"port": 8765, "transport": "http",
                       "exec": {"enabled": True}, "git": {"enabled": git}},
            "workspaces": workspaces,
        }), config_dir=private,
        inventory=ActiveRuntimeInventory(paths=(private.parent / "runtime",)),
    )


def _ws(root, paths=("py-direct",), runners=()):
    return {"root": str(root), "exec": {"enabled": True,
            "paths": list(paths), "runners": list(runners)}}


def _invoke(service, args=ARGS):
    return service.invoke_exec(
        args["workspace"], args["cwd"], args["argv"],
        dry_run=args["dry_run"])


async def _wire(port, exercise):
    async with httpx2.AsyncClient(
        base_url=f"http://127.0.0.1:{port}", trust_env=False,
        timeout=httpx2.Timeout(5.0, read=10.0),
    ) as http:
        async with streamable_http_client(
            f"http://127.0.0.1:{port}/mcp", http_client=http,
        ) as (reader, writer):
            async with ClientSession(reader, writer) as sdk:
                await sdk.initialize()
                await exercise(http, sdk)


def test_four_sync_previews_block_fifth_apply_and_discovery(mvp, monkeypatch):
    _, root, *_ = mvp
    spaces = {"a": _ws(root)}
    for name in "bcde":
        other = root.parent / name
        (other / "py-direct").mkdir(parents=True)
        spaces[name] = _ws(other)
    service = _service(mvp, spaces)
    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    entered = {name: threading.Event() for name in "abcd"}
    release = {name: threading.Event() for name in "abcd"}
    real_preview = WorkspaceService._lbe_preview

    def hold(ctx, cwd, argv, timeout):
        result = real_preview(ctx, cwd, argv, timeout)
        if ctx.name in entered:
            entered[ctx.name].set()
            assert release[ctx.name].wait(20)
        return result

    monkeypatch.setattr(WorkspaceService, "_lbe_preview", staticmethod(hold))

    async def exercise(http, sdk):
        async def status(expected):
            direct = service.info()
            rest = await http.get("/info")
            assert rest.status_code == 200
            mcp = await sdk.call_tool("gateway_info", {})
            assert not mcp.is_error
            assert direct == rest.json() == mcp.structured_content
            listed = await http.get("/workspaces")
            assert listed.status_code == 200
            mcp_list = await sdk.call_tool("list_workspaces", {})
            assert not mcp_list.is_error
            assert listed.json() == mcp_list.structured_content == service.list_workspaces()
            assert service._lbe_owner.snapshot()["reserved_slots"] == 0
            policy = direct["exec_policy"]
            assert policy["available"] is expected
            reasons = policy["mvp_readiness"]["blocking_codes"]
            assert reasons == ([] if expected else ["sync_request_capacity_exhausted"])
            assert not policy["capacity_exhausted"]
            assert policy["completion_capability"] == ("best_effort" if expected else "none")
            assert next(w for w in direct["workspaces"] if w["id"] == "e")[
                "exec_apply_available"] is expected

        await status(True)  # 3 occupied previews
        fourth = pool.submit(_invoke, service, {**ARGS, "workspace": "d", "dry_run": True})
        assert await asyncio.to_thread(entered["d"].wait, 5)
        await status(False)  # 4 occupied previews, no original children
        args = {**ARGS, "workspace": "e"}
        with pytest.raises(GatewayError) as error:
            _invoke(service, args)
        assert error.value.code == "busy"
        rest = await http.post("/run", json=args)
        assert rest.status_code == 409 and rest.json()["error"] == "busy"
        mcp = await sdk.call_tool("run_command", args)
        assert mcp.is_error and mcp.structured_content == {"error": "busy"}
        release["d"].set()
        assert (await asyncio.to_thread(fourth.result, 5))["status"] == "preview"
        await status(True)

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            try:
                active = [pool.submit(_invoke, service, {**ARGS, "workspace": n,
                                                         "dry_run": True}) for n in "abc"]
                assert all(entered[n].wait(5) for n in "abc")
                with _f1_real_tcp_listener(service) as port:
                    asyncio.run(asyncio.wait_for(_wire(port, exercise), 15))
            finally:
                for event in release.values():
                    event.set()
            assert all(f.result(5)["status"] == "preview" for f in active)
    finally:
        service.close()


@pytest.mark.parametrize("code,may_run", [
    ("waiter_disconnected", False), ("waiter_disconnected", True),
    ("exec_state_unavailable", True),
])
def test_typed_exec_error_uncertainty_on_official_mcp(mvp, monkeypatch, code, may_run):
    make, *_ = mvp
    service = make()
    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    calls = []

    def fail(_worker, plan, **_kwargs):
        calls.append(plan)
        raise LbeWorkerError(code, process_may_be_running=may_run)

    monkeypatch.setattr(LbeWorker, "run", fail)

    async def exercise(http, sdk):
        with pytest.raises(GatewayError) as error:
            _invoke(service)
        assert error.value.code == code
        assert error.value.details == {"process_may_be_running": may_run}
        rest = await http.post("/run", json=ARGS)
        assert rest.json()["error"] == code
        assert rest.json()["details"] == error.value.details
        result = await sdk.call_tool("run_command", ARGS)
        assert result.is_error
        assert result.structured_content == {
            "error": code, "details": {"process_may_be_running": may_run}}
        assert len(calls) == 3

    try:
        with _f1_real_tcp_listener(service) as port:
            asyncio.run(asyncio.wait_for(_wire(port, exercise), 15))
    finally:
        service.close()


def test_exec_error_whitelists_only_literal_boolean():
    result = _exec_error_result(GatewayError("exec_state_unavailable", "private",
        details={"process_may_be_running": True, "private": "/not-public"}))
    assert result.structured_content == {
        "error": "exec_state_unavailable", "details": {"process_may_be_running": True}}
    for invalid in (None, 1, "true"):
        result = _exec_error_result(GatewayError("exec_state_unavailable", "private",
            details={"process_may_be_running": invalid, "private": "/not-public"}))
        assert result.structured_content == {"error": "exec_state_unavailable"}


@pytest.mark.parametrize("change", [
    "lock_missing", "lock_replaced", "root_missing", "root_replaced",
    "root_mode", "lock_mode", "lock_unlocked", "lock_shared", "foreign_lock",
])
def test_existing_only_live_root_and_lock_are_checked_before_apply(mvp, monkeypatch, change):
    make, _, private, *_ = mvp
    service = make()
    state = private / "exec-state"
    lock = state / "owner.lock"
    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    monkeypatch.setattr(LbeWorker, "run", _deny_spawn)
    competitor = None
    try:
        assert service.info()["exec_policy"]["available"]
        if change.startswith("lock_") and change in {"lock_missing", "lock_replaced"}:
            lock.rename(state / "preserved.lock")
            if change == "lock_replaced":
                lock.touch(mode=0o600)
        elif change in {"root_missing", "root_replaced"}:
            state.rename(private / "preserved-state")
            if change == "root_replaced":
                state.mkdir(mode=0o700)
                lock.touch(mode=0o600)
        elif change == "root_mode":
            state.chmod(0o755)
        elif change == "lock_mode":
            lock.chmod(0o644)
        else:
            fcntl.flock(service._exec_state._lock_fd, fcntl.LOCK_UN)
            if change == "lock_shared":
                fcntl.flock(service._exec_state._lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            elif change == "foreign_lock":
                competitor = lock.open("rb")
                fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(GatewayError) as error:
            _invoke(service)
        assert error.value.code == "exec_state_unavailable"
        assert not service.info()["exec_policy"]["available"]
        assert service.info()["exec_policy"]["durability_state"] == "unavailable"
        assert not service.list_workspaces()["workspaces"][0]["exec_apply_available"]
        assert service._lbe_owner.snapshot()["reserved_slots"] == 0
        if change == "lock_mode":
            lock.chmod(0o600)
            with pytest.raises(GatewayError, match="unavailable"):
                service._exec_state.require_healthy()
    finally:
        if competitor is not None:
            competitor.close()
        service.close()


def test_historical_fifo_record_is_quarantined_without_blocking(mvp, monkeypatch):
    _, _, private, *_ = mvp
    state = private / "exec-state"
    name = "r-" + "a" * 32 + ".json"
    os.mkfifo(state / name, 0o600)
    original = os.open

    def guarded(path, flags, *args, **kwargs):
        if path == name:
            # RED cannot block: inspect flags before opening the scratch FIFO.
            assert flags & os.O_NONBLOCK
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)
    store = ExecStateStore(state, existing_only=True)
    try:
        assert store.durability_state == "quarantined"
        assert store.quarantine_reason_code == "corrupt_record"
        assert (state / name).exists()
    finally:
        store.close()


@pytest.mark.parametrize("replace_at", ["root", "cwd_during_selection"])
def test_named_launch_path_must_match_pinned_fd(mvp, monkeypatch, replace_at):
    make, root, *_ = mvp
    service = make()
    calls = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **kw: calls.append((a, kw)) or object())
    try:
        ctx = service.get("a")
        plan = prepare_lbe_work_plan(ctx, cwd=ARGS["cwd"], argv=ARGS["argv"])
        launch = make_trusted_lbe_launcher(ctx, mvp_tools=service._mvp_tools)
        if replace_at == "root":
            root.rename(root.parent / "preserved-a")
            (root / "py-direct" / "src").mkdir(parents=True)
        else:
            real_select = MvpTrustedTools.select_launch

            def swap(self, *args, **kwargs):
                result = real_select(self, *args, **kwargs)
                (root / "py-direct").rename(root / "preserved-cwd")
                (root / "py-direct" / "src").mkdir(parents=True)
                return result

            monkeypatch.setattr(MvpTrustedTools, "select_launch", swap)
        with pytest.raises(LbeNoChildStarted):
            launch(plan)
        assert calls == []
    finally:
        service.close()


@pytest.mark.parametrize("runners", [(), (".=direct",)])
@pytest.mark.parametrize("argv", [
    ["python", "-m", "pytest", "-q"],
    ["python", "-m", "compileall", "-q", "./src"],
])
def test_exact_direct_rows_in_containing_scope(mvp, monkeypatch, runners, argv):
    _, root, *_ = mvp
    service = _service(mvp, {"a": _ws(root, (".",), runners)})
    calls = []
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **kw: calls.append((a, kw)) or object())

    def fake_run(_worker, plan, **_kwargs):
        assert plan.runner == "direct" and plan.runner_project == "."
        launch = make_trusted_lbe_launcher(service.get("a"), mvp_tools=service._mvp_tools)
        launch(plan)
        return {"status": "exited", "executed": True, "exit_code": 0}

    monkeypatch.setattr(LbeWorker, "run", fake_run)
    try:
        args = {**ARGS, "argv": argv}
        assert _invoke(service, args)["status"] == "exited"
        assert len(calls) == 1
        assert calls[0][1]["cwd"] == str(root / "py-direct")
        with pytest.raises(GatewayError) as error:
            _invoke(service, {**args, "argv": argv + ["--extra"]})
        assert error.value.code in {"command_not_allowed", "invalid_argument"}
        assert len(calls) == 1
    finally:
        service.close()


def test_retired_reader_fault_blocks_before_delayed_owner_callback():
    owner = DirectChildOwner()
    callback_entered = threading.Event()
    callback_release = threading.Event()

    def delay_callback():
        callback_entered.set()
        callback_release.wait(5)

    token = owner.reserve("a")
    drain, selector, *_ = create(grace=1, on_fault=delay_callback)
    owner.prepare_pipe_drain(token, drain)
    child = WaitableFakeOriginal()
    owner.bind(token, child)
    drain.attach(*fake_pipes())
    try:
        assert child.ready.wait(2)
        assert owner.observe(token, wait_seconds=0).status == "timed_out"
        child.exit.set()
        assert owner.observe(token, wait_seconds=2).status == "exited"
        selector.put(71, OSError("synthetic reader fault"))
        assert callback_entered.wait(2)
        assert owner.snapshot()["unavailable"]
        assert not owner.can_admit_any(("b",))
        with pytest.raises(LbeOwnerError, match="exec_state_unavailable"):
            owner.reserve("b")
    finally:
        child.exit.set()
        callback_release.set()
        assert drain.wait_finished(2)
        owner.close()


def test_finished_retired_readers_do_not_report_stale_busy():
    owner = DirectChildOwner()
    drains = []
    try:
        for name in "abcd":
            token = owner.reserve(name)
            drain, selector, *_ = create(grace=1)
            owner.prepare_pipe_drain(token, drain)
            child = WaitableFakeOriginal()
            owner.bind(token, child)
            drain.attach(*fake_pipes())
            child.exit.set()
            assert owner.observe(token, wait_seconds=2).status == "exited"
            drains.append((drain, selector))
        for drain, selector in drains:
            if not drain.wait_finished(0):
                selector.put(71, b"")
                selector.put(72, b"")
        assert all(d.wait_finished(2) for d, _ in drains)
        assert owner.can_admit_any(("e",))
        token = owner.reserve("e")
        owner.spawn_failed(token)
    finally:
        owner.close()


@pytest.mark.parametrize("state_kind", ["missing", "unknown"])
def test_real_git_add_status_and_file_write_with_adverse_exec_state(mvp, monkeypatch, state_kind):
    _, root, private, *_ = mvp
    other = root.parent / "denied"
    other.mkdir()
    safe = root / "py-direct" / "safe.txt"
    safe.write_text("BEFORE\n")
    def git(*argv):
        return subprocess.run(["git", *argv], cwd=root, check=True,
                              stdin=subprocess.DEVNULL, capture_output=True).stdout
    git("init", "-q")
    state = private / "exec-state"
    if state_kind == "missing":
        state.rename(private / "preserved-state")
        preserved = private / "preserved-state"
        expected = "exec_state_unavailable"
    else:
        store = ExecStateStore(state, existing_only=True)
        try:
            st = root.stat()
            attempt = store.prepare("a", (st.st_dev, st.st_ino))
            store.mark_unknown(attempt)
        finally:
            store.close()
        preserved = state
        expected = "exec_quarantined"
    before_state = {p.name: p.read_bytes() for p in preserved.iterdir()}
    config = _ws(root)
    config.update(write={"enabled": True, "paths": ["py-direct"]},
                  git={"allowed_commands": ["status", "add"]})
    service = _service(mvp, {"a": config, "b": {"root": str(other)}}, git=True)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(subprocess, "Popen", _deny_spawn)
            patch.setattr(LbeWorker, "run", _deny_spawn)
            with pytest.raises(GatewayError) as error:
                _invoke(service)
            assert error.value.code == expected
        assert service._lbe_owner.snapshot()["reserved_slots"] == 0
        status = service.invoke_git("a", "status", dry_run=False)
        assert status["exit_code"] == 0 and status["execute_started"] is True
        file = service.invoke("a", "read_file", "py-direct/safe.txt")
        service.invoke("a", "write_file", "py-direct/safe.txt", "AFTER\n",
                       file["file_sha256"], dry_run=False)
        assert safe.read_bytes() == b"AFTER\n"
        added = service.invoke_git("a", "add", paths=["py-direct/safe.txt"], dry_run=False)
        assert added["exit_code"] == 0 and added["execute_started"] is True
        assert git("diff", "--cached", "--name-only").splitlines() == [b"py-direct/safe.txt"]
        assert git("show", ":py-direct/safe.txt") == b"AFTER\n"
        with pytest.raises(GatewayError) as error:
            service.invoke_git("b", "add", paths=["denied.txt"], dry_run=False)
        assert error.value.code == "git_command_not_allowed"
        with pytest.raises(GatewayError) as error:
            service.invoke("b", "create_file", "denied.txt", "NO", False)
        assert error.value.code == "write_disabled"
        assert not (other / "denied.txt").exists()
        assert {p.name: p.read_bytes() for p in preserved.iterdir()} == before_state
        assert state.exists() is (state_kind == "unknown")
        assert not service.info()["exec_policy"]["available"]
    finally:
        service.close()


@pytest.mark.parametrize("enabled", [True, False])
def test_v2_cli_matches_apply_readiness(mvp, monkeypatch, capsys, enabled):
    from types import SimpleNamespace
    import uvicorn
    from gateway import multi_cli, sensitive_grants

    make, _, private, *_ = mvp
    service = make(workspace_enabled=enabled)
    monkeypatch.setattr(multi_cli, "read_workspace_config", lambda _: service.settings)
    monkeypatch.setattr(multi_cli, "WorkspaceService", lambda *a, **kw: service)
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    monkeypatch.setattr(sensitive_grants, "ApprovalListener", lambda _:
                        SimpleNamespace(start=lambda: None, close=lambda: None))
    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    assert service.info()["exec_policy"]["available"] is enabled
    args = SimpleNamespace(config=str(private / "gateway.json"), check=False, http_only=True)
    assert multi_cli.run_multi(args) == 0
    out = capsys.readouterr()
    assert not out.out and "preview eligible" in out.err
    assert "cleanup proof" not in out.err
    if enabled:
        assert "six-command apply eligible (best effort, original child only)" in out.err
    else:
        assert "six-command apply blocked (dual_opt_in_or_scope_missing)" in out.err


def test_parent_direct_transport_and_exact_pipenv_project(mvp, monkeypatch):
    _, root, *_ = mvp
    service = _service(mvp, {"a": _ws(root, (".",), (".=direct",))})
    monkeypatch.setattr(subprocess, "Popen", _deny_spawn)
    calls = []

    def fake_run(_worker, plan, **kwargs):
        calls.append((plan.cwd, plan.runner, plan.runner_project))
        return {"status": "exited", "executed": True, "exit_code": 0}

    monkeypatch.setattr(LbeWorker, "run", fake_run)

    async def exercise(http, sdk):
        local = _invoke(service)
        rest = await http.post("/run", json=ARGS)
        result = await sdk.call_tool("run_command", ARGS)
        assert not result.is_error and local == rest.json() == result.structured_content
        wrong = {**ARGS, "cwd": "py-pipenv"}
        assert (await http.post("/run", json=wrong)).json()["error"] == "command_not_allowed"
        denied = await sdk.call_tool("run_command", wrong)
        assert denied.is_error and denied.structured_content == {"error": "command_not_allowed"}

    try:
        with _f1_real_tcp_listener(service) as port:
            asyncio.run(asyncio.wait_for(_wire(port, exercise), 15))
        assert calls == [("py-direct", "direct", ".")] * 3
    finally:
        service.close()


def test_official_mcp_ambiguous_spawn_latches_real_worker(mvp, monkeypatch):
    make, *_ = mvp
    service = make()
    attempts = []

    def ambiguous(*args, **kwargs):
        attempts.append(args)
        raise OSError("private launcher detail")

    monkeypatch.setattr(subprocess, "Popen", ambiguous)

    async def exercise(http, sdk):
        result = await sdk.call_tool("run_command", ARGS)
        assert result.is_error
        assert result.structured_content == {
            "error": "exec_state_unavailable",
            "details": {"process_may_be_running": True},
        }
        assert "private launcher detail" not in str(result.content)
        policy = (await http.get("/info")).json()["exec_policy"]
        assert policy["owner_unavailable"] and not policy["available"]
        assert service._lbe_owner.snapshot()["reserved_slots"] == 1
        assert len(attempts) == 1

    try:
        with _f1_real_tcp_listener(service) as port:
            asyncio.run(asyncio.wait_for(_wire(port, exercise), 15))
    finally:
        service.close()
