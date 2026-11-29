"""LOCAL rev1.1 acceptance *body* candidate, not a native entrypoint.

No CLI, product imports, host probes, installation or permission grant on
import. A separately reviewed first-foreign controller must supply the actual
qualified product service, inputs, event and budget. The shell entrypoint
remains fail-closed. T0 may exercise the body with a disposable FakeWorker;
such observations must never be labelled native acceptance.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import threading
import time
from typing import NamedTuple

PRODUCT_HEAD = "6b984e5a7ffb6dc80c96bb33841465503ad6b584"
PRODUCT_TREE = "bcd0340ac4903012c8f6caa5026954342142e3c8"
DESIGN_BLOB = "3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0"
TIMEOUT = 120
RESERVE = 180
ROUTES = ("Direct", "REST", "MCP")
# Literal contract, independent of product's selector.
class Case(NamedTuple):
    name: str
    cwd: str
    argv: tuple[str, ...]
    runner: str = "direct"

    @property
    def effective(self):
        return ("pipenv", "run", *self.argv) if self.runner == "pipenv" else self.argv

CASES = (
    Case("S1", "py-direct", ("python", "-m", "pytest", "-q")),
    Case("S2", "py-direct", ("python", "-m", "compileall", "-q", "./src")),
    Case("S3", "py-pipenv", ("python", "-m", "pytest", "-q"), "pipenv"),
    Case("S4", "go-project", ("go", "test", "./...")),
    Case("S5", "go-project", ("go", "vet", "./...")),
    Case("S6", "go-project", ("go", "build", "-o", "bin/app", "./cmd/app")),
)

class AcceptanceBlocked(RuntimeError):
    """Stop new admissions; preserve existing receipts; no retry or kill."""

def require(condition, code):
    if not condition:
        raise AcceptanceBlocked(code)

def budget(deadline):
    require(time.monotonic() + TIMEOUT + RESERVE <= deadline, "BUDGET_EXHAUSTED")

def request(case):
    return {"workspace": "a", "cwd": case.cwd, "argv": list(case.argv),
            "timeout_seconds": TIMEOUT, "dry_run": False}

def check_result(case, result, owner):
    expected = {
        "workspace": "a", "cwd": case.cwd, "requested_argv": list(case.argv),
        "effective_argv": list(case.effective), "runner": case.runner,
        "status": "exited", "executed": True, "exit_code": 0,
        "timed_out": False, "dry_run": False, "output_complete": True,
        "pipe_reader_failed": False, "pipe_reader_finished": True,
        "stdout_truncated": False, "stderr_truncated": False,
        "process_may_be_running": True, "cleanup_proven": False,
        "full_descendant_tree_clean": "not_proven", "output_limit_chars": 48000,
    }
    require(type(result) is dict and all(type(result.get(k)) is type(v)
            and result[k] == v for k, v in expected.items()), "RESULT_NOT_COMPLETE_EXIT")
    require(all(type(result.get(k)) is str and len(result[k]) <= 48000
                for k in ("stdout", "stderr")), "OUTPUT_CONTRACT")
    require(owner.get("unavailable") is False and owner.get("closing") is False
            and owner.get("reserved_slots") == 0
            and owner.get("running_direct_children") == 0, "OWNER_NOT_IDLE")

def artifact_identity(path):
    """Observe an output; never execute it, remove it or follow a symlink."""
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(s.st_mode) and not path.is_symlink()
            and s.st_nlink == 1, "UNSAFE_GO_OUTPUT")
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    require(path.lstat() == s, "GO_OUTPUT_CHANGED_WHILE_READING")
    return {"sha256": digest, "size": s.st_size, "inode": s.st_ino,
            "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns}

def check_token(token):
    require(type(token) is str and len(token) >= 32 and token.isascii()
            and all(c.isalnum() or c in "-_" for c in token), "INVALID_PRIVATE_TEST_TOKEN")

@contextmanager
def loopback(service, token):
    """Reuse the existing Boundary. Port is prebound; no proxy or Tunnel."""
    check_token(token)
    import uvicorn
    from gateway.http_multi import create_multi_app

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server = thread = None
    errors = []
    try:
        sock.bind(("127.0.0.1", 0))
        sock.listen(32)
        sock.setblocking(False)
        host, port = sock.getsockname()
        require(host == "127.0.0.1" and port > 0, "WRONG_LISTENER")
        app = create_multi_app(service, port=port, token=token, enable_mcp=True)
        server = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, lifespan="on", log_level="error",
            access_log=False, proxy_headers=False, server_header=False,
            date_header=False,
        ))
        def serve():
            try:
                server.run(sockets=[sock])
            except BaseException as e:
                errors.append(type(e).__name__)
        thread = threading.Thread(target=serve, name="local-mvp-loopback", daemon=True)
        thread.start()
        deadline = time.monotonic() + 8
        while not server.started:
            require(not errors and thread.is_alive() and time.monotonic() < deadline,
                    "LISTENER_START_FAILED")
            time.sleep(.04)
        yield port
    finally:
        if server is not None:
            server.should_exit = True
        if thread is not None:
            thread.join(timeout=8)
        sock.close()
        require(thread is None or not thread.is_alive(), "LISTENER_STOP_UNCERTAIN")
        require(not errors, "LISTENER_FAILED")

async def six_body(service, root, port, token, *, before_case, record, deadline):
    """Run exactly 18 ordered observations through one already admitted service.

    before_case and record are future controller's admission/receipt hooks,
    not a substitute for first-foreign authority. A raw response is saved
    before deciding it is acceptable. Any exception stops the loop.
    """
    check_token(token)
    import httpx2
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    base = f"http://127.0.0.1:{port}"
    go_output = Path(root) / "go-project" / "bin" / "app"
    count = 0
    async with httpx2.AsyncClient(
            base_url=base, headers={"Authorization": "Bearer " + token},
            trust_env=False, timeout=httpx2.Timeout(150.0)) as http:
        health = await http.get("/health")
        require(health.status_code == 200 and health.json().get("mcp_enabled") is True,
                "HEALTH_UNAVAILABLE")
        async with streamable_http_client(base + "/mcp", http_client=http) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                names = {x.name for x in (await session.list_tools()).tools}
                require({"run_command", "gateway_info"} <= names, "MCP_TOOLS_UNAVAILABLE")
                for case in CASES:
                    for route in ROUTES:
                        budget(deadline)
                        before_case("SIX", case.name, route)
                        previous = artifact_identity(go_output) if case.name == "S6" else None
                        args = request(case)
                        if route == "Direct":
                            result = await asyncio.to_thread(
                                service.invoke_exec, args["workspace"], args["cwd"], args["argv"],
                                timeout_seconds=TIMEOUT, dry_run=False)
                        elif route == "REST":
                            reply = await http.post("/run", json=args)
                            if reply.status_code != 200:
                                record("six_error", {"case": case.name, "route": route,
                                                       "http_status": reply.status_code})
                                raise AcceptanceBlocked("REST_REQUEST_FAILED")
                            result = reply.json()
                        else:
                            reply = await session.call_tool("run_command", args)
                            if reply.is_error or reply.structured_content is None:
                                record("six_error", {"case": case.name, "route": route,
                                                       "mcp_error": True})
                                raise AcceptanceBlocked("MCP_REQUEST_FAILED")
                            result = reply.structured_content
                        owner = service._lbe_owner.snapshot()
                        record("six_result", {"case": case.name, "route": route,
                                               "result": result, "owner": owner})
                        check_result(case, result, owner)
                        if case.name == "S6":
                            current = artifact_identity(go_output)
                            record("go_output", {"route": route, "before": previous,
                                                 "after": current})
                            require(current is not None and current["size"] > 0
                                    and current != previous, "GO_OUTPUT_NOT_OBSERVED")
                        count += 1
    require(count == 18, "SIX_INCOMPLETE")
    return count

def _git_file(service, root, before, after, phase, record):
    path = Path(root) / "py-direct" / "safe.txt"
    git = service.invoke_git("a", "status", timeout_seconds=30, dry_run=False)
    record("mixed_git", {"phase": phase, "result": git})
    require(git.get("exit_code") == 0 and git.get("execute_started") is True
            and git.get("repository_checked") is True
            and git.get("cleanup_status") == "complete", "MIXED_GIT_FAILED")
    original = service.invoke("a", "read_file", "py-direct/safe.txt")
    require(path.read_text() == before and original.get("file_sha256")
            == hashlib.sha256(before.encode()).hexdigest(), "MIXED_BEFORE_HASH")
    service.invoke("a", "write_file", "py-direct/safe.txt", after,
                   original["file_sha256"], dry_run=False)
    updated = service.invoke("a", "read_file", "py-direct/safe.txt")
    require(path.read_text() == after and updated.get("file_sha256")
            == hashlib.sha256(after.encode()).hexdigest(), "MIXED_AFTER_HASH")
    record("mixed_file", {"phase": phase, "before_sha256": original["file_sha256"],
                           "after_sha256": updated["file_sha256"]})

def mixed_body(service, root, private, *, before_case, record, deadline):
    """Separate prepared service: S1 really overlaps real local File/Git.
    
    Caller must have durably completed SIX and admitted MIXED. Fixture is
    preapproved, no remote, has INITIAL safe.txt and the bounded overlap test.
    No product service or original child's state is reset or force terminated.
    """
    from gateway.core import GatewayError
    from unittest.mock import patch

    budget(deadline)
    before_case("MIXED", "S1", "Direct")
    _git_file(service, root, "INITIAL\n", "BEFORE\n", "before", record)
    done = threading.Event()
    box = {}
    def run_s1():
        try:
            box["value"] = service.invoke_exec("a", CASES[0].cwd, list(CASES[0].argv),
                                              timeout_seconds=TIMEOUT, dry_run=False)
        except BaseException as e:
            box["error"] = type(e).__name__
        finally:
            done.set()
    budget(deadline)
    before_case("MIXED", "S1", "launch")
    child = threading.Thread(target=run_s1, daemon=True, name="local-mvp-mixed-s1")
    child.start()
    marker = Path(root) / "py-direct" / "native-started.marker"
    started_by = min(time.monotonic() + 20, deadline)
    while not marker.is_file():
        require(not done.is_set() and time.monotonic() < started_by, "MIXED_START_UNCERTAIN")
        time.sleep(.04)
    first = service._lbe_owner.snapshot()
    record("mixed_overlap_before", first)
    require(not done.is_set() and first["running_direct_children"] == 1
            and first["reserved_slots"] == 1, "MIXED_NO_ORIGINAL_CHILD")
    _git_file(service, root, "BEFORE\n", "DURING\n", "during", record)
    last = service._lbe_owner.snapshot()
    record("mixed_overlap_after", last)
    require(not done.is_set() and last["running_direct_children"] == 1
            and last["reserved_slots"] == 1, "MIXED_NO_OVERLAP")
    child.join(timeout=max(0, min(TIMEOUT + 5, deadline - time.monotonic())))
    record("mixed_child", {"result": box.get("value"), "error": box.get("error"),
                           "owner": service._lbe_owner.snapshot()})
    require(not child.is_alive() and "error" not in box and "value" in box,
            "MIXED_RESULT_UNCERTAIN")
    check_result(CASES[0], box["value"], service._lbe_owner.snapshot())
    _git_file(service, root, "DURING\n", "AFTER\n", "after", record)
    # Synthetic historical record only, after the actual original exit.
    st = Path(root).stat()
    store = service._exec_state
    attempt = store.prepare("a", (st.st_dev, st.st_ino))
    store.mark_unknown(attempt)
    old = Path(private) / "exec-state" / ("r-" + attempt + ".json")
    old_bytes = old.read_bytes()
    # Never put the genuine Git calls inside a global Popen veto.
    with patch("subprocess.Popen", side_effect=AssertionError("UNKNOWN cannot spawn")), patch(
            "gateway.lbe_worker.LbeWorker.run", side_effect=AssertionError("UNKNOWN cannot dispatch")):
        try:
            service.invoke_exec("a", CASES[0].cwd, list(CASES[0].argv),
                                timeout_seconds=TIMEOUT, dry_run=False)
        except GatewayError as e:
            require(e.code == "exec_quarantined", "WRONG_UNKNOWN_DENIAL")
        else:
            raise AcceptanceBlocked("UNKNOWN_ALLOWED_EXEC")
    record("mixed_unknown_denial", {"code": "exec_quarantined"})
    _git_file(service, root, "AFTER\n", "UNDER_UNKNOWN\n", "under-UNKNOWN", record)
    require(store.durability_state == "quarantined" and old.read_bytes() == old_bytes,
            "UNKNOWN_RECORD_CHANGED")
    return 1

# Fixed synthetic sources only; Pipfile/lock and existing qualified .venv
# must be provided separately. No acquisition, import, seeding or install.
SIX_FIXTURE = {
    "py-direct/src/__init__.py": "",
    "py-direct/src/example.py": "ANSWER = 42\n",
    "py-direct/test_fixture.py": "from src.example import ANSWER\ndef test_fixture(): assert ANSWER == 42\n",
    "py-pipenv/test_fixture.py": "def test_fixture(): assert 21 * 2 == 42\n",
    "go-project/go.mod": "module example.invalid/disposable\n\ngo 1.23.0\n",
    "go-project/fixture.go": "package fixture\nconst Answer = 42\n",
    "go-project/fixture_test.go": 'package fixture\nimport "testing"\nfunc TestFixture(t *testing.T) { if Answer != 42 { t.Fatal("fixture") } }\n',
    "go-project/cmd/app/main.go": "package main\nfunc main() {}\n",
}
MIXED_FIXTURE = {
    "py-direct/safe.txt": "INITIAL\n",
    "py-direct/test_native_overlap.py":
        "import time\nfrom pathlib import Path\ndef test_native_overlap():\n"
        "    Path(__file__).with_name('native-started.marker').write_text('STARTED')\n"
        "    time.sleep(8)\n    assert 6 * 7 == 42\n",
}

class ReceiptWriter:
    """Private single-event report storage, NOT a run-authorization ledger.

    Creates a fresh directory, never replaces a receipt, never resumes.
    Final summary is observations only, not N1-L, R10 or an independent PASS.
    Trusted caller must separately prove directory/host identity and admission.
    """
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, exist_ok=False)
        require(stat.S_IMODE(self.directory.stat().st_mode) == 0o700, "REPORT_NOT_PRIVATE")
        self.files = []
        self.kinds = []
        self.finished = False

    def _write(self, name, raw):
        fd = os.open(self.directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        directory_fd = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        self.files.append((name, hashlib.sha256(raw).hexdigest()))

    def record(self, kind, value):
        require(not self.finished, "REPORT_ALREADY_FINALIZED")
        name = f"{len(self.kinds)+1:03d}.json"
        self._write(name, (json.dumps({"kind": kind, "value": value},
                                      ensure_ascii=True, sort_keys=True) + "\n").encode())
        self.kinds.append(kind)

    def finish(self, status):
        require(not self.finished and status in {"OBSERVATIONS_COMPLETE", "BLOCKED", "FAIL"},
                "INVALID_REPORT_STATUS")
        if status == "OBSERVATIONS_COMPLETE":
            require(self.kinds.count("six_result") == 18
                    and self.kinds.count("mixed_child") == 1
                    and self.kinds.count("mixed_unknown_denial") == 1, "INCOMPLETE_REPORT")
        self.finished = True
        data = {"status": status, "product_head": PRODUCT_HEAD, "product_tree": PRODUCT_TREE,
                "design_blob": DESIGN_BLOB, "six_result_count": self.kinds.count("six_result"),
                "native_acceptance": "NOT_ASSESSED", "integration": "NOT_TESTED",
                "r10": "BLOCKED", "execution_identity": "REQUIRES_QUALIFIED_CONTROLLER",
                "dynamic_execution": "NOT_EXHAUSTIVELY_ATTESTED"}
        self._write("summary.json", (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        self._write("report.md", ("# LOCAL acceptance observations\n\n"
                                 + "\n".join(f"- {k}: {v}" for k, v in data.items()) + "\n").encode())
        self._write("SHA256SUMS", "".join(f"{digest}  {name}\n"
                                          for name, digest in self.files).encode())
