"""Official ClientSession over real loopback HTTP, with a nonnative Worker.

One complete Multi app and WorkspaceService serve Direct, REST and MCP.
The existing disposable fixture supplies inert tool bytes; Popen is forbidden.
This proves transport/admission parity, not native or Mac/Tunnel acceptance.
"""
from __future__ import annotations

import asyncio
import subprocess

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from gateway.core import GatewayError
from gateway.lbe_worker import LbeWorker
from test_lbe_mvp_apply_t0 import mvp
from test_multi_exec_f1 import _f1_real_tcp_listener


# Independent literal acceptance vectors, not generated from the selector.
_CASES = (
    ("py-direct", ["python", "-m", "pytest", "-q"], "direct"),
    ("py-direct", ["python", "-m", "compileall", "-q", "./src"], "direct"),
    ("py-pipenv", ["python", "-m", "pytest", "-q"], "pipenv"),
    ("go-project", ["go", "test", "./..."], "direct"),
    ("go-project", ["go", "vet", "./..."], "direct"),
    ("go-project", ["go", "build", "-o", "bin/app", "./cmd/app"], "direct"),
)


def test_same_service_six_commands_official_client_over_real_http(mvp, monkeypatch):
    make, *_ = mvp
    service = make()
    visited = []
    outcome = {"status": "exited", "exit_code": 0, "output_complete": True}

    def no_native(*_args, **_kwargs):
        raise AssertionError("loopback SAFE T0 must not launch a child")

    def fake_run(self, plan, **_kwargs):
        visited.append((plan.workspace, plan.cwd, plan.requested_argv,
                        plan.runner, plan.effective_argv))
        return {
            **outcome, "executed": True, "timed_out": False,
            "stdout": "SAFE-T0 fake output: 中文\n", "stderr": "fake stderr\n",
            "stdout_truncated": False, "stderr_truncated": False,
            "process_may_be_running": True, "cleanup_proven": False,
            "full_descendant_tree_clean": "not_proven",
            "output_limit_chars": 48000,
            "content_trust": "untrusted_command_output",
        }

    monkeypatch.setattr(subprocess, "Popen", no_native)
    monkeypatch.setattr(LbeWorker, "run", fake_run)

    def direct(args):
        return service.invoke_exec(
            args["workspace"], args["cwd"], args["argv"],
            dry_run=args["dry_run"])

    async def exercise(port):
        # No ASGITransport or Client(server): these clients use actual TCP.
        # Disable environment proxies and keep every request on this loopback.
        async with httpx2.AsyncClient(
            base_url=f"http://127.0.0.1:{port}", trust_env=False,
            timeout=httpx2.Timeout(5.0, read=10.0),
        ) as http:
            async with streamable_http_client(
                f"http://127.0.0.1:{port}/mcp", http_client=http,
            ) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    tools = {tool.name for tool in (await session.list_tools()).tools}
                    assert {"run_command", "gateway_info", "list_workspaces"} <= tools
                    rest_info = await http.get("/info")
                    assert rest_info.status_code == 200
                    sdk_info = await session.call_tool("gateway_info", {})
                    assert sdk_info.is_error is not True
                    assert sdk_info.structured_content == rest_info.json() == service.info()

                    async def parity(args):
                        local = direct(args)
                        rest = await http.post("/run", json=args)
                        assert rest.status_code == 200, rest.text
                        sdk = await session.call_tool("run_command", args)
                        assert sdk.is_error is not True
                        assert sdk.structured_content == rest.json() == local
                        return local

                    for cwd, argv, runner in _CASES:
                        args = {"workspace": "a", "cwd": cwd,
                                "argv": argv, "dry_run": True}
                        before = len(visited)
                        preview = await parity(args)
                        effective = (["pipenv", "run"] + argv
                                     if runner == "pipenv" else argv)
                        assert preview["status"] == "preview"
                        assert preview["executed"] is False
                        assert preview["requested_argv"] == argv
                        assert preview["effective_argv"] == effective
                        assert preview["runner"] == runner
                        assert len(visited) == before

                        applied = await parity({**args, "dry_run": False})
                        assert applied["status"] == "exited"
                        assert applied["exit_code"] == 0
                        assert applied["stdout"] == "SAFE-T0 fake output: 中文\n"
                        assert applied["cleanup_proven"] is False
                        expected = ("a", cwd, tuple(argv), runner, tuple(effective))
                        assert visited[before:] == [expected] * 3

                    assert len(visited) == 18
                    for args, code, status in (
                        ({"workspace": "a", "cwd": "go-project",
                          "argv": ["go", "test", "./another"], "dry_run": False},
                         "command_not_allowed", 403),
                        ({"workspace": "absent", "cwd": "py-direct",
                          "argv": ["python", "-m", "pytest", "-q"], "dry_run": False},
                         "workspace_not_found", 404),
                    ):
                        with pytest.raises(GatewayError) as denied:
                            direct(args)
                        assert denied.value.code == code
                        rest = await http.post("/run", json=args)
                        assert rest.status_code == status
                        assert rest.json()["error"] == code
                        sdk = await session.call_tool("run_command", args)
                        assert sdk.is_error is True
                        assert sdk.structured_content == {"error": code}
                    assert len(visited) == 18

                    args = {"workspace": "a", "cwd": "py-direct",
                            "argv": ["python", "-m", "pytest", "-q"], "dry_run": False}
                    # Native failure is a command result, not a protocol error;
                    # an unknown child outcome must stay explicitly uncertain.
                    for state, code, complete in (("exited", 7, True),
                                                   ("unknown", None, False)):
                        outcome.update(status=state, exit_code=code, output_complete=complete)
                        result = await parity(args)
                        assert result["status"] == state
                        assert result["exit_code"] == code
                        assert result["output_complete"] is complete
                        assert result["process_may_be_running"] is True
                        assert result["cleanup_proven"] is False
                    assert len(visited) == 24  # no hidden client retry

    try:
        with _f1_real_tcp_listener(service) as port:
            asyncio.run(asyncio.wait_for(exercise(port), timeout=30.0))
    finally:
        service.close()
