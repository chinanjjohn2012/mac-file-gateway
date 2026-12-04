"""LOCAL rev1.2 acceptance *body* candidate, not a native entrypoint.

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
# Rev1.2 is a scoped amendment; both immutable design identities are required.
DESIGN_BLOB = "5c405c77e49d96ca778dcebea1831e1a2eda9011"
DESIGN_SHA256 = "91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90"
DESIGN_PARENT_BLOB = "3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0"
DESIGN_PARENT_SHA256 = "513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85"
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
    require(type(owner) is dict and owner.get("unavailable") is False
            and owner.get("closing") is False
            and type(owner.get("reserved_slots")) is int and owner["reserved_slots"] == 0
            and type(owner.get("running_direct_children")) is int
            and owner["running_direct_children"] == 0, "OWNER_NOT_IDLE")

def artifact_identity(path):
    """Observe an output; never execute it, remove it or follow a symlink."""
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(s.st_mode) and not path.is_symlink()
            and s.st_nlink == 1, "UNSAFE_GO_OUTPUT")
    def identity(st):
        # atime can change solely because we read the file.
        return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
                st.st_mtime_ns, st.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        require(identity(os.fstat(f.fileno())) == identity(s), "GO_OUTPUT_CHANGED_BEFORE_READ")
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        require(identity(os.fstat(f.fileno())) == identity(s), "GO_OUTPUT_CHANGED_WHILE_READING")
    require(identity(path.lstat()) == identity(s), "GO_OUTPUT_CHANGED_WHILE_READING")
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

def _check_git(result):
    require(type(result) is dict and type(result.get("exit_code")) is int
            and result["exit_code"] == 0 and result.get("execute_started") is True
            and result.get("repository_checked") is True
            and result.get("cleanup_status") == "complete", "MIXED_GIT_FAILED")

def _git_file(service, root, before, after, phase, record, check_live):
    path = Path(root) / "py-direct" / "safe.txt"
    check_live()
    git = service.invoke_git("a", "status", timeout_seconds=30, dry_run=False)
    record("mixed_git", {"phase": phase, "command": "status", "result": git})
    _check_git(git)
    check_live()
    original = service.invoke("a", "read_file", "py-direct/safe.txt")
    require(path.read_text() == before and original.get("file_sha256")
            == hashlib.sha256(before.encode()).hexdigest(), "MIXED_BEFORE_HASH")
    check_live()
    service.invoke("a", "write_file", "py-direct/safe.txt", after,
                   original["file_sha256"], dry_run=False)
    check_live()
    updated = service.invoke("a", "read_file", "py-direct/safe.txt")
    require(path.read_text() == after and updated.get("file_sha256")
            == hashlib.sha256(after.encode()).hexdigest(), "MIXED_AFTER_HASH")
    record("mixed_file", {"phase": phase, "before_sha256": original["file_sha256"],
                           "after_sha256": updated["file_sha256"]})
    check_live()
    added = service.invoke_git("a", "add", paths=["py-direct/safe.txt"],
                               timeout_seconds=30, dry_run=False)
    record("mixed_git", {"phase": phase, "command": "add",
                         "paths": ["py-direct/safe.txt"], "result": added})
    _check_git(added)

def mixed_body(service, root, private, *, before_case, check_live, record, deadline):
    """Separate prepared service: S1 really overlaps real local File/Git.
    
    Caller must have durably completed SIX and admitted MIXED. Fixture is
    preapproved, no remote, has INITIAL safe.txt and the bounded overlap test.
    No product service or original child's state is reset or force terminated.
    """
    from gateway.core import GatewayError
    from unittest.mock import patch

    def admit_operation():
        check_live()
        require(time.monotonic() + 30 + RESERVE <= deadline, "MIXED_BUDGET_EXHAUSTED")

    budget(deadline)
    require(not (Path(root) / "py-direct" / "native-started.marker").exists(),
            "MIXED_STALE_START_MARKER")
    _git_file(service, root, "INITIAL\n", "BEFORE\n", "before", record, admit_operation)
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
    before_case("MIXED", "S1", "Direct")
    child = threading.Thread(target=run_s1, daemon=True, name="local-mvp-mixed-s1")
    child.start()
    marker = Path(root) / "py-direct" / "native-started.marker"
    started_by = min(time.monotonic() + 20, deadline)
    while not marker.is_file():
        check_live()
        require(not done.is_set() and time.monotonic() < started_by, "MIXED_START_UNCERTAIN")
        time.sleep(.04)
    first = service._lbe_owner.snapshot()
    record("mixed_overlap_before", first)
    require(not done.is_set() and first["running_direct_children"] == 1
            and first["reserved_slots"] == 1, "MIXED_NO_ORIGINAL_CHILD")
    def admit_overlap():
        admit_operation()
        live = service._lbe_owner.snapshot()
        require(not done.is_set() and live["running_direct_children"] == 1
                and live["reserved_slots"] == 1, "MIXED_NO_OVERLAP")
    _git_file(service, root, "BEFORE\n", "DURING\n", "during", record, admit_overlap)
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
    check_live()
    _git_file(service, root, "DURING\n", "AFTER\n", "after", record, admit_operation)
    check_live()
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
    _git_file(service, root, "AFTER\n", "UNDER_UNKNOWN\n", "under-UNKNOWN", record, admit_operation)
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
        "    time.sleep(15)\n    assert 6 * 7 == 42\n",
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
            require(stat.S_IMODE(os.fstat(out.fileno()).st_mode) == 0o600,
                    "REPORT_FILE_NOT_PRIVATE")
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

    def records(self):
        """Read back the bytes, not just in-memory counts."""
        require(not self.finished, "REPORT_ALREADY_FINALIZED")
        require({p.name for p in self.directory.iterdir()} == {n for n, _ in self.files},
                "REPORT_FILE_SET_CHANGED")
        result = []
        for name, expected in self.files:
            path = self.directory / name
            st = path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                    and st.st_uid == os.geteuid()
                    and stat.S_IMODE(st.st_mode) == 0o600, "UNSAFE_RECEIPT")
            raw = path.read_bytes()
            require(hashlib.sha256(raw).hexdigest() == expected, "RECEIPT_CHANGED")
            result.append(json.loads(raw))
        return result

    def verify_six_prefix(self, count):
        rows = self.records()
        expected = [(case, route) for case in CASES for route in ROUTES][:count]
        relevant = [x for x in rows if x["kind"] in {"six_result", "go_output", "six_error"}]
        sequence = []
        for case, route in expected:
            sequence.append(("six_result", case.name, route))
            if case.name == "S6":
                sequence.append(("go_output", None, route))
        require([(x["kind"], x["value"].get("case"), x["value"].get("route"))
                 for x in relevant] == sequence, "SIX_RECEIPT_SEQUENCE")
        six = [x["value"] for x in relevant if x["kind"] == "six_result"]
        require(len(six) == count, "INCOMPLETE_REPORT")
        for value, (case, route) in zip(six, expected):
            require(value.get("case") == case.name and value.get("route") == route,
                    "SIX_MATRIX_MISMATCH")
            check_result(case, value["result"], value["owner"])
        builds = [x["value"] for x in rows if x["kind"] == "go_output"]
        require([x.get("route") for x in builds] ==
                [route for case, route in expected if case.name == "S6"],
                "GO_OUTPUT_RECEIPTS_MISSING")
        for value in builds:
            require(value.get("after") and value["after"]["size"] > 0
                    and value["after"] != value["before"], "GO_OUTPUT_NOT_OBSERVED")
        require(not any(x["kind"] == "six_error" for x in rows), "SIX_ERROR_RECORDED")
        # Hash of the exact ordered SIX and output receipts; not a native verdict.
        return hashlib.sha256(json.dumps(
            [x for x in rows if x["kind"] in {"six_result", "go_output"}],
            sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def verify_six(self):
        return self.verify_six_prefix(18)

    def verify_mixed(self):
        rows = self.records()
        def values(kind):
            return [x["value"] for x in rows if x["kind"] == kind]
        phases = ["before", "during", "after", "under-UNKNOWN"]
        git = values("mixed_git")
        require([(x.get("phase"), x.get("command")) for x in git] ==
                [(p, c) for p in phases for c in ("status", "add")], "MIXED_GIT_INCOMPLETE")
        for item in git:
            _check_git(item["result"])
            if item["command"] == "add":
                require(item.get("paths") == ["py-direct/safe.txt"], "MIXED_ADD_PATH")
        require([x.get("phase") for x in values("mixed_file")] == phases,
                "MIXED_FILE_INCOMPLETE")
        for kind in ("mixed_overlap_before", "mixed_overlap_after"):
            overlap = values(kind)
            require(len(overlap) == 1 and overlap[0].get("running_direct_children") == 1
                    and overlap[0].get("reserved_slots") == 1, "MIXED_NO_OVERLAP")
        child = values("mixed_child")
        require(len(child) == 1 and child[0].get("error") is None, "MIXED_RESULT_UNCERTAIN")
        check_result(CASES[0], child[0]["result"], child[0]["owner"])
        require(values("mixed_unknown_denial") == [{"code": "exec_quarantined"}],
                "MIXED_UNKNOWN_NOT_PROVED")

    def finish(self, status):
        require(not self.finished and status in {"OBSERVATIONS_COMPLETE", "BLOCKED", "FAIL"},
                "INVALID_REPORT_STATUS")
        if status == "OBSERVATIONS_COMPLETE":
            self.verify_six()
            self.verify_mixed()
        self.finished = True
        data = {"status": status, "product_head": PRODUCT_HEAD, "product_tree": PRODUCT_TREE,
                "design_blob": DESIGN_BLOB, "design_sha256": DESIGN_SHA256,
                "design_parent_blob": DESIGN_PARENT_BLOB, "design_parent_sha256": DESIGN_PARENT_SHA256,
                "six_result_count": self.kinds.count("six_result"),
                "native_acceptance": "NOT_ASSESSED", "integration": "NOT_TESTED",
                "r10": "BLOCKED", "execution_identity": "REQUIRES_QUALIFIED_CONTROLLER",
                "dynamic_execution": "NOT_EXHAUSTIVELY_ATTESTED"}
        self._write("summary.json", (json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
        self._write("report.md", ("# LOCAL acceptance observations\n\n"
                                 + "\n".join(f"- {k}: {v}" for k, v in data.items()) + "\n").encode())
        self._write("SHA256SUMS", "".join(f"{digest}  {name}\n"
                                          for name, digest in self.files).encode())

# This is the single-machine event storage required by LOCAL section 3.B.3.
# It is not an Owner authentication mechanism or a runnable bootstrap. The
# approved first-foreign bootstrap must verify the actual approval provenance,
# host identity, checkouts and input lock BEFORE constructing this object.
# All current uses are disposable SAFE T0 with synthetic identity records.
class LocalEvent:
    IDENTITY_KEYS = {"run_id", "attempt", "host_id", "uid", "product_head",
                     "product_tree", "control_head", "control_tree", "design_blob",
                     "design_sha256", "design_parent_blob", "design_parent_sha256",
                     "input_lock_sha256"}

    def __init__(self, control_root, approved, observed, *, expires_at, preflight_started):
        require(type(approved) is dict and type(observed) is dict
                and set(approved) == set(observed) == self.IDENTITY_KEYS
                and approved == observed, "RUN_IDENTITY_MISMATCH")
        require(type(approved["attempt"]) is int and approved["attempt"] == 1
                and type(approved["uid"]) is int and approved["uid"] > 0
                and type(approved["host_id"]) is str and bool(approved["host_id"]),
                "INVALID_RUN_IDENTITY")
        for key, length in (("run_id", 32), ("control_head", 40), ("control_tree", 40),
                            ("input_lock_sha256", 64)):
            value = approved[key]
            require(type(value) is str and len(value) == length
                    and all(c in "0123456789abcdef" for c in value), "INVALID_RUN_IDENTITY")
        require(approved["product_head"] == PRODUCT_HEAD
                and approved["product_tree"] == PRODUCT_TREE
                and approved["design_blob"] == DESIGN_BLOB
                and approved["design_sha256"] == DESIGN_SHA256
                and approved["design_parent_blob"] == DESIGN_PARENT_BLOB
                and approved["design_parent_sha256"] == DESIGN_PARENT_SHA256, "WRONG_CONTRACT")
        now = time.monotonic()
        require(type(expires_at) in (float, int) and time.time() < expires_at
                and type(preflight_started) in (float, int)
                and 0 <= now - preflight_started <= 900, "RUN_EXPIRED_OR_PREFLIGHT_BUDGET")
        root = Path(control_root)
        st = root.lstat()
        require(root.is_absolute() and root.resolve(strict=True) == root
                and stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) == 0o700, "CONTROL_ROOT_NOT_PRIVATE")
        self.directory = root / approved["run_id"]
        # Atomic create; NEVER resume/reuse, even if a prior run crashed before
        # writing consumed.json. Keep all partial evidence on disk.
        self.directory.mkdir(mode=0o700, exist_ok=False)
        self.expires_at = expires_at
        self.overall_deadline = preflight_started + 4800
        self.deadline = min(now + 2700, self.overall_deadline)
        self.phase = "SIX"
        self.stopped = False
        self.six_hash = None
        self.next_case = 0
        self.binding = dict(approved)
        self.journal = ReceiptWriter(self.directory / "journal")
        self.journal.record("consumed", {"identity": self.binding, "expires_at": expires_at,
                                         "phase": "SIX", "attempt": 1})
        # Directory entry itself must be durable before subsequent execution.
        for directory in (self.directory, root):
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        self.report = ReceiptWriter(self.directory / "observations")

    def check_live(self):
        try:
            require(not self.stopped and self.phase in {"SIX", "MIXED"}
                    and not os.path.lexists(self.directory / "REVOKED")
                    and time.time() < self.expires_at
                    and time.monotonic() < min(self.deadline, self.overall_deadline),
                    "RUN_STOPPED_REVOKED_OR_EXPIRED")
            self.journal.records()
            self.report.records()
        except BaseException:
            self.stopped = True
            raise

    def before_case(self, phase, name, route):
        self.check_live()
        try:
            require(phase == self.phase, "WRONG_PHASE")
            expected = ([(c.name, r) for c in CASES for r in ROUTES]
                        if phase == "SIX" else [("S1", "Direct")])
            require(self.next_case < len(expected)
                    and expected[self.next_case] == (name, route), "WRONG_OR_REPEATED_CASE")
            budget(self.deadline)
            if phase == "SIX":
                self.report.verify_six_prefix(self.next_case)
            else:
                require(self.report.verify_six() == self.six_hash, "SIX_RECEIPT_CHANGED")
            self.next_case += 1
        except BaseException:
            self.stopped = True
            raise

    def enter_mixed(self):
        self.check_live()
        try:
            require(self.phase == "SIX" and self.next_case == 18, "SIX_NOT_COMPLETE")
            digest = self.report.verify_six()
            self.journal.record("six_complete", {"six_receipt_sha256": digest, "phase": "MIXED"})
            self.six_hash = digest
            self.phase = "MIXED"
            self.next_case = 0
            self.deadline = min(time.monotonic() + 1200, self.overall_deadline)
        except BaseException:
            self.stopped = True
            raise

    def finish(self):
        self.check_live()
        try:
            require(self.phase == "MIXED" and self.next_case == 1
                    and self.report.verify_six() == self.six_hash, "INCOMPLETE_EVENT")
            self.report.verify_mixed()
            self.report.finish("OBSERVATIONS_COMPLETE")
            self.journal.record("event_complete", {"phase": "COMPLETE",
                                                    "six_receipt_sha256": self.six_hash})
            self.phase = "COMPLETE"
            self.stopped = True
        except BaseException:
            self.stopped = True
            raise

    def stop(self, status="BLOCKED"):
        # No cleanup, signals or rearm. Even if persistence fails, consumed
        # directory forbids a second event with this run_id.
        require(self.phase != "COMPLETE", "EVENT_ALREADY_COMPLETE")
        self.stopped = True
        self.phase = "STOPPED"
        self.journal.record("event_stopped", {"status": status})
        if not self.report.finished:
            self.report.finish(status)


def run_bodies(event, six_service, six_root, mixed_service_factory, mixed_root,
               mixed_private, token):
    """The single sequence behind the future entrypoint; NOT a launch grant.

    Caller must first qualify and consume the actual approved event, select
    the precise product and control checkouts, provision only the approved
    new fixture roots, and supply the real selected-source witness. No CLI
    reaches this function today. Test-only factories are not native evidence.
    MIXED factory is never called until SIX is durably complete. Failure or
    uncertain teardown must not trigger another service, child or retry.
    """
    try:
        event.check_live()
        try:
            with loopback(six_service, token) as port:
                asyncio.run(six_body(
                    six_service, six_root, port, token,
                    before_case=event.before_case, record=event.report.record,
                    deadline=event.deadline))
        finally:
            # Graceful close only; may wait for actual leased operations.
            # No forcibly terminating a child or recycling a live descriptor.
            six_service.close()
        event.enter_mixed()
        event.check_live()
        mixed_service = mixed_service_factory()
        try:
            mixed_body(mixed_service, mixed_root, mixed_private,
                       before_case=event.before_case, check_live=event.check_live,
                       record=event.report.record, deadline=event.deadline)
        finally:
            mixed_service.close()
        event.finish()
    except BaseException:
        if event.phase != "COMPLETE":
            # Mark the event stopped before attempting best-effort receipt
            # preservation. A disk failure cannot make this event reusable.
            event.stopped = True
            try:
                event.stop()
            except BaseException:
                # Retain partial records and original exception. No repair.
                pass
        raise


# Fresh ordinary product service assembly. Only a separately qualified
# first-foreign bootstrap may call this in a real local acceptance event.
# No auto-install, Git init, state repair, or public authorization entrypoint.
class FixturePaths(NamedTuple):
    boundary: Path
    workspace: Path
    private: Path
    runtime: Path

def _owned_directory(path, *, private=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "FIXTURE_PATH_NOT_CANONICAL")
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and not st.st_mode & 0o022, "FIXTURE_DIRECTORY_NOT_OWNED")
    if private:
        require(stat.S_IMODE(st.st_mode) == 0o700, "FIXTURE_NOT_PRIVATE")
    return path

def _exclusive_bytes(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())

def _phase_paths(test_root, phase):
    require(phase in {"SIX", "MIXED"}, "WRONG_FIXTURE_PHASE")
    root = _owned_directory(test_root, private=True)
    b = root / phase.lower()
    return FixturePaths(b, b / "workspace", b / "private", b / "runtime")

def prepare_fixture_sources(test_root, phase):
    """Only fixed synthetic sources, in a NEW separately approved test root.

    No execution, environment seeding, or repair. Pipfile/lock, existing
    trusted .venv and local Git repository are separate qualified inputs.
    """
    paths = _phase_paths(test_root, phase)
    paths.boundary.mkdir(mode=0o700, exist_ok=False)
    paths.workspace.mkdir(mode=0o700, exist_ok=False)
    fixtures = SIX_FIXTURE if phase == "SIX" else MIXED_FIXTURE
    for relative, content in fixtures.items():
        target = paths.workspace / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _exclusive_bytes(target, content.encode("utf-8"))
    if phase == "SIX":
        (paths.workspace / "go-project/bin").mkdir(mode=0o700, exist_ok=False)
    return paths

def _check_fixture_sources(paths, phase):
    """Check exact synthetic source set; no symlink or shadow project source.

    The actual contents/selection inside .venv and .git must additionally
    be established by the separate selected-input qualification.
    """
    _owned_directory(paths.boundary, private=True)
    _owned_directory(paths.workspace, private=True)
    expected = SIX_FIXTURE if phase == "SIX" else MIXED_FIXTURE
    opaque = {"py-pipenv/.venv"} if phase == "SIX" else {".git"}
    extra = {"py-pipenv/Pipfile", "py-pipenv/Pipfile.lock"} if phase == "SIX" else set()
    allowed_dirs = {str(p) for name in (*expected, *opaque, *extra)
                    for p in Path(name).parents if str(p) != "."}
    allowed_dirs |= opaque
    if phase == "SIX":
        allowed_dirs.add("go-project/bin")
    actual = set()
    actual_dirs = set()
    def walk(directory):
        for item in directory.iterdir():
            rel = item.relative_to(paths.workspace).as_posix()
            st = item.lstat()
            require(st.st_uid == os.geteuid() and not st.st_mode & 0o022,
                    "FIXTURE_INPUT_NOT_OWNED")
            if stat.S_ISDIR(st.st_mode):
                require(rel in allowed_dirs, "UNEXPECTED_FIXTURE_DIRECTORY")
                actual_dirs.add(rel)
                if rel not in opaque:
                    walk(item)
                else:
                    _owned_directory(item)
            else:
                require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                        and rel in set(expected) | extra, "UNEXPECTED_FIXTURE_SOURCE")
                actual.add(rel)
                if rel in expected:
                    require(item.read_bytes() == expected[rel].encode("utf-8"),
                            "FIXTURE_SOURCE_CHANGED")
    walk(paths.workspace)
    require(actual == set(expected) | extra and actual_dirs == allowed_dirs,
            "FIXTURE_INPUT_MISSING")
    if phase == "SIX":
        _owned_directory(paths.workspace / "py-pipenv/.venv/bin")
        require((paths.workspace / "py-pipenv/.venv/bin/python").is_file(),
                "VENV_INTERPRETER_MISSING")

def open_fixture_service(event, test_root, phase, selected_tools, *, verify_inputs):
    """Real WorkspaceService factory for a previously qualified phase.

    Not an authority check on its own. The reviewed bootstrap must verify
    actual approval, executable sources, inputs and domain before first
    foreign execution. verify_inputs is its live input recheck, not a
    self-reported grant. SAFE T0 supplies an inert oracle instead.
    """
    event.check_live()
    require(event.phase == phase and event.next_case == 0, "WRONG_SERVICE_PHASE")
    paths = _phase_paths(test_root, phase)
    require(not os.path.lexists(paths.private) and not os.path.lexists(paths.runtime),
            "FIXTURE_STATE_ALREADY_EXISTS")
    require(type(selected_tools) is dict and set(selected_tools) == {"python", "pipenv", "go"}
            and all(type(p) is str and Path(p).is_absolute()
                    for p in selected_tools.values()), "TOOL_SELECTION_INVALID")
    _check_fixture_sources(paths, phase)
    verify_inputs(paths, selected_tools, phase)
    event.check_live()
    paths.private.mkdir(mode=0o700, exist_ok=False)
    paths.runtime.mkdir(mode=0o700, exist_ok=False)
    _exclusive_bytes(paths.private / "mvp-exec-tools.json",
                     json.dumps({"executables": selected_tools}, sort_keys=True).encode())
    from gateway.lbe_mvp_first_setup import initialize_fresh_v2_exec_state
    from gateway.workspaces import ActiveRuntimeInventory, WorkspaceService
    from gateway.workspaces_config import parse_workspace_config

    event.check_live()
    initialize_fresh_v2_exec_state(
        paths.private, operator_confirmed_first_install=True,
        operator_confirmed_gateway_stopped=True)
    workspace = {"root": str(paths.workspace), "exec": {
        "enabled": True, "paths": ["py-direct", "py-pipenv", "go-project"]
        if phase == "SIX" else ["py-direct"],
        "runners": ["py-pipenv=pipenv"] if phase == "SIX" else []}}
    server = {"port": 8765, "transport": "http", "exec": {"enabled": True}}
    if phase == "MIXED":
        server["git"] = {"enabled": True}
        workspace["git"] = {"allowed_commands": ["status", "add"]}
        workspace["write"] = {"enabled": True, "paths": ["py-direct"]}
    config = parse_workspace_config({"schema_version": 2, "server": server,
                                     "workspaces": {"a": workspace}})
    event.check_live()
    service = WorkspaceService(config, config_dir=paths.private,
                               inventory=ActiveRuntimeInventory(paths=(paths.runtime,)))
    try:
        policy = service.info()["exec_policy"]
        require(policy.get("available") is True and policy.get("apply_configured") is True
                and policy.get("tool_selection_ready") is True
                and policy.get("quarantined") is False, "SERVICE_ADMISSION_NOT_READY")
        event.check_live()
        return service
    except BaseException:
        service.close()
        raise

def run_prepared_event(event, test_root, selected_tools, *, verify_inputs):
    """Connect both separately prepared roots to the existing one-event body.

    No CLI activates this yet. An ephemeral token stays in this process.
    A failure cannot open a second event or repair old state.
    """
    import secrets
    try:
        six = _phase_paths(test_root, "SIX")
        mixed = _phase_paths(test_root, "MIXED")
        event.check_live()
        _check_fixture_sources(six, "SIX")
        _check_fixture_sources(mixed, "MIXED")
        verify_inputs(six, selected_tools, "SIX")
        verify_inputs(mixed, selected_tools, "MIXED")
        token = secrets.token_urlsafe(32)
        service = open_fixture_service(event, test_root, "SIX", selected_tools,
                                       verify_inputs=verify_inputs)
        run_bodies(event, service, six.workspace,
                   lambda: open_fixture_service(
                       event, test_root, "MIXED", selected_tools, verify_inputs=verify_inputs),
                   mixed.workspace, mixed.private, token)
    except BaseException:
        if event.phase not in {"STOPPED", "COMPLETE"}:
            event.stopped = True
            try:
                event.stop()
            except BaseException:
                pass
        raise
