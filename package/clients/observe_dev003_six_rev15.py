"""Rev1.5 repeatable SIX18 development client; NOT qualified or a grant.

No setup, acquisition, environment qualification, product modification, retry,
cleanup or arbitrary requests. Use only after the separate Owner event decision,
manual admission, source verification and genuine first-install provisioning.
The product's existing WorkspaceService, worker, HTTP/MCP and launcher own Exec.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import threading
import time

HEAD = "033827f02aa63ea39bac962bab80d17d58760caa"
TREE = "102cdd23d1fdaf2889761fd146cde67c9f851965"
PORT = 18765
# Expected prepared S3 inputs, reconciled against original preparation reports.
# These are reference pins, not proof of current local files or event admission.
# Manual live preflight must independently check them and the installed runtime.
S3_PIPFILE_SHA256 = "53d08599df3dab5601f447063287459b09e4807b368dbe20d58997329f826957"
S3_LOCK_SHA256 = "4c95900bd343b3973afd883163be01673acdf48d3d2ac843823888c522563213"
S3_FIXTURE_SHA256 = "c3ab002b57cf72e5cffc8770c4c5abdb25352b299dfee37a6f98f2b7c2d778d1"
CASES = (
    ("S1", "py-direct", ("python", "-m", "pytest", "-q")),
    ("S2", "py-direct", ("python", "-m", "compileall", "-q", "./src")),
    ("S3", "py-pipenv", ("python", "-m", "pytest", "-q")),
    ("S4", "go-project", ("go", "test", "./...")),
    ("S5", "go-project", ("go", "vet", "./...")),
    ("S6", "go-project", ("go", "build", "-o", "bin/app", "./cmd/app")),
)
# Actual tool selection is the separately bound private mvp-exec-tools.json.


def config(root: Path, prepared_root: Path) -> dict:
    return {
        "schema_version": 2,
        "server": {"port": PORT, "transport": "http", "exec": {"enabled": True}},
        "workspaces": {"a": {"root": str(prepared_root / "workspace"),
            "exec": {"enabled": True, "paths": ["py-direct", "py-pipenv", "go-project"],
                     "runners": ["py-direct=direct", "py-pipenv=pipenv", "go-project=direct"]}}},
    }


def arguments(case: tuple) -> dict:
    _, cwd, argv = case
    return {"workspace": "a", "cwd": cwd, "argv": list(argv),
            "timeout_seconds": 120, "dry_run": False}


def pytest_witness(stdout: str, stderr: str, expected: int) -> bool:
    """Exact final summary for the prebound fixed fixture, not arbitrary exit 0."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines or re.fullmatch(rf"{expected} passed in [0-9]+(?:\.[0-9]+)?s", lines[-1]) is None:
        return False
    # Reject contradictory/additional pytest summaries, including stderr.
    # The fixed quiet fixtures require exactly one clean completion summary.
    summary = re.compile(r"^(?:=+\s*)?\d+\s+(?:passed|failed|skipped|deselected|xfailed|xpassed|errors?|warnings?)\b")
    return sum(bool(summary.match(line.strip())) for line in
               (stdout + "\n" + stderr).splitlines()) == 1


def observed_success(result: dict, case: tuple, *, phase: str = "SIX") -> bool:
    cid, cwd, argv = case
    if (type(result) is not dict or phase not in ("SIX", "MIXED")
            or (phase == "MIXED" and case != CASES[0])):
        return False
    expected_pytest = 3 if phase == "MIXED" else (2 if cid in ("S1", "S3") else None)
    runner = "pipenv" if cid == "S3" else "direct"
    effective = ["pipenv", "run", *argv] if cid == "S3" else list(argv)
    pipfile = S3_PIPFILE_SHA256 if cid == "S3" else None
    return (
        result.get("workspace") == "a" and result.get("cwd") == cwd
        and result.get("requested_argv") == list(argv)
        and result.get("effective_argv") == effective
        and result.get("runner") == runner
        and result.get("runner_project") == cwd
        and "planned_go_output" in result
        and result["planned_go_output"] == ("go-project/bin/app" if case[0] == "S6" else None)
        and "planned_script_sha256" in result and result["planned_script_sha256"] is None
        and "planned_pipfile_sha256" in result and result["planned_pipfile_sha256"] == pipfile
        and result.get("process_may_be_running") is True
        and result.get("dry_run") is False and result.get("mode") == "local_best_effort"
        and result.get("status") == "exited" and result.get("executed") is True
        and type(result.get("exit_code")) is int and result["exit_code"] == 0
        and result.get("timed_out") is False
        and result.get("pipe_reader_failed") is False
        and result.get("pipe_reader_finished") is True
        and result.get("output_complete") is True
        and result.get("stdout_truncated") is False
        and result.get("stderr_truncated") is False
        and result.get("cleanup_proven") is False
        and result.get("full_descendant_tree_clean") == "not_proven"
        and type(result.get("output_limit_chars")) is int and result["output_limit_chars"] == 48000
        and result.get("content_trust") == "untrusted_command_output"
        and isinstance(result.get("stdout"), str) and len(result["stdout"]) <= 48000
        and isinstance(result.get("stderr"), str) and len(result["stderr"]) <= 48000
        # SIX S1/S3 require both fixed tests; MIXED S1 requires all three.
        # Never count skip/deselect/partial/contradictory output as a witness.
        and (expected_pytest is None or pytest_witness(result["stdout"], result["stderr"], expected_pytest))
    )


# This cap is only for reading the tiny synthetic build artifact, not a native
# command/output permission, disk quota, or descendant termination guarantee.
BUILD_READ_LIMIT = 64 * 1024 * 1024


@contextmanager
def build_parent_fds(root: Path, expected: tuple | None = None):
    """Open the fixed physical root/Workspace/Go/bin chain, never follow links.

    The already approved canonical root and private directory identities are
    prerequisites. Hold FDs while reading, compare the initial directory IDs,
    and recheck the live path after reading. Not a same-UID sandbox.
    """
    if not root.is_absolute() or '..' in root.parts or root == Path('/'):
        raise ValueError('Noncanonical test root')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fds = []
    ids = []
    try:
        fd = os.open('/', flags)
        fds.append(fd)
        # Starting from / avoids an unnoticed symlink in the root's ancestors.
        names = (*root.parts[1:], 'workspace', 'go-project', 'bin')
        for index, name in enumerate(names):
            fd = os.open(name, flags, dir_fd=fd)
            fds.append(fd)
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError('Build parent is not a directory')
            if index >= len(root.parts) - 2:
                if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
                    raise ValueError('Build parent is not private and owned')
                if ids and st.st_dev != ids[0][0]:
                    raise ValueError('Build parent device changed')
                ids.append((st.st_dev, st.st_ino))
        identity = tuple(ids)
        if len(identity) != 4 or (expected is not None and identity != expected):
            raise ValueError('Build parent identity changed')
        yield fd, identity
    finally:
        for fd in reversed(fds):
            os.close(fd)


def build_parent_identity(root: Path) -> tuple:
    with build_parent_fds(root) as (_, ids):
        return ids


def build_output_digest(root: Path, expected: tuple) -> dict:
    """Read only the fixed regular, single-link synthetic output, by FD."""
    def identity(st):
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022
                or st.st_size <= 0 or st.st_size > BUILD_READ_LIMIT):
            raise ValueError('Build output is not an eligible regular single-link file')
        return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    with build_parent_fds(root, expected) as (parent, _):
        before = identity(os.stat('app', dir_fd=parent, follow_symlinks=False))
        if before[0] != expected[-1][0]:
            raise ValueError('Build output device changed')
        fd = os.open('app', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            if identity(os.fstat(fd)) != before:
                raise ValueError('Build output changed before read')
            digest = hashlib.sha256()
            remaining = before[5]
            while remaining:
                data = os.read(fd, min(remaining, 65536))
                if not data:
                    raise ValueError('Build output shortened')
                digest.update(data)
                remaining -= len(data)
            if os.read(fd, 1) or identity(os.fstat(fd)) != before:
                raise ValueError('Build output changed during read')
            with build_parent_fds(root, expected) as (live_parent, _):
                if identity(os.stat('app', dir_fd=live_parent, follow_symlinks=False)) != before:
                    raise ValueError('Build output path changed during read')
            return {'path': 'go-project/bin/app', 'sha256': digest.hexdigest(),
                    'size': before[5]}
        finally:
            os.close(fd)


def save(path: Path, data: dict) -> None:
    # Preserve the original result. Never replace an existing receipt.
    payload = (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")
    with path.open("xb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    print(path.name, "SHA256=" + hashlib.sha256(payload).hexdigest(), flush=True)


SIX_ROUTES = ("Direct", "REST", "MCP")
MIXED_GATES = ("MIXED", "MIXED-native", "MIXED-after")
DIAGNOSTIC_STAGES = {
    "SIX": frozenset(("CLIENT_SETUP", "LISTENER_SETUP", "SERVICE_SETUP",
        "LISTENER_READY", "LISTENER_SERVE", "SDK_CONTEXT", "MCP_INITIALIZE", "MCP_LIST_TOOLS",
        "STATUS_COMPARISON", "ADMISSION", "REQUEST_IN_FLIGHT",
        "RECEIPT_ROLE_QUALIFICATION", "PHASE_CLOSE")),
    "MIXED": frozenset(("CLIENT_SETUP", "ADMISSION", "SERVICE_SETUP",
        "GROUP_BEFORE", "REQUEST_IN_FLIGHT", "OVERLAP", "GROUP_DURING",
        "RECEIPT_ROLE_QUALIFICATION", "GROUP_AFTER", "PHASE_CLOSE")),
}


class AdmissionDeclined(RuntimeError):
    """A typed, local action-gate decline, not a qualified terminal or grant."""
    def __init__(self, category):
        if category not in ("STOP", "NON_CONTINUE", "EOF"):
            raise ValueError("Invalid admission decline category")
        self.category = category
        super().__init__("Operator declined admission")


def action_label(control, route, case, *, row=None):
    run_id = control.start["run_id"]
    phase = control.phase
    if type(run_id) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", run_id) is None:
        raise ValueError("Invalid action run identity")
    if phase == "SIX":
        if route not in SIX_ROUTES or case not in CASES:
            raise ValueError("Invalid SIX action")
        expected = CASES.index(case) * 3 + SIX_ROUTES.index(route) + 1
        if type(row) is not int or row != expected:
            raise ValueError("Invalid SIX ordinal")
        ordinal = f" row={row:02d}/18"
    elif phase == "MIXED" and route in MIXED_GATES and case == CASES[0] and row is None:
        ordinal = ""
    else:
        raise ValueError("Invalid action phase")
    return f"ACTION_REQUIRED run={run_id} phase={phase}{ordinal} route={route} case={case[0]}"


def labelled_admission(control, route, case, *, row=None):
    print(action_label(control, route, case, row=row), flush=True)
    operator_admission(route, case)


def operator_admission(route: str, case: tuple) -> None:
    """Exact personal action token. Never persist the supplied text."""
    if not sys.stdin.isatty():
        raise RuntimeError("Interactive operator input required; stop")
    try:
        answer = input(f"ACTION_REQUIRED {route}/{case[0]}: literal CONTINUE only if still eligible; "
                       "STOP to decline. Other text, empty input or EOF will NOT send a request: ")
    except EOFError:
        raise AdmissionDeclined("EOF") from None
    if answer != "CONTINUE":
        raise AdmissionDeclined("STOP" if answer == "STOP" else "NON_CONTINUE")


def exception_category(exc):
    """Return only fixed categories, never arbitrary class names/messages."""
    if type(exc) is AdmissionDeclined:
        return "RuntimeError"
    for kind in (RuntimeError, ValueError, EOFError, TimeoutError, OSError,
                 PermissionError, FileNotFoundError, TypeError, KeyError,
                 AssertionError, KeyboardInterrupt, ExceptionGroup, BaseExceptionGroup):
        if type(exc) is kind:
            return kind.__name__
    return "OTHER"


def diagnostic_snapshot(exc, *, phase, stage, route=None, case=None, completed=0):
    """Bounded diagnostic only; this cannot qualify a receipt or an effect."""
    if (phase not in DIAGNOSTIC_STAGES or stage not in DIAGNOSTIC_STAGES[phase]
            or type(completed) is not int or not 0 <= completed <= 18
            or (phase == "MIXED" and completed != 18)
            or (route is None) != (case is None)
            or (route is not None and (route not in (SIX_ROUTES if phase == "SIX" else MIXED_GATES)
                or case not in ([c[0] for c in CASES] if phase == "SIX" else ["S1"])))):
        raise ValueError("Invalid diagnostic position")
    categories = []
    truncated = False
    unavailable = False
    visited = 0

    def visit(error, depth):
        nonlocal truncated, unavailable, visited
        if len(categories) >= 16 or depth > 4 or visited >= 80:
            truncated = True
            return
        visited += 1
        if isinstance(error, BaseExceptionGroup):
            # Use the built-in descriptor, not a subclass's property.
            try:
                children = BaseExceptionGroup.exceptions.__get__(error)
            except BaseException:
                unavailable = True
                return
            if depth == 4:
                truncated = True
                return
            for child in children:
                if len(categories) >= 16 or visited >= 80:
                    truncated = True
                    break
                visit(child, depth + 1)
        elif isinstance(error, BaseException):
            categories.append(exception_category(error))
        else:
            unavailable = True

    visit(exc, 0)
    return {"schema": "STOP_RECOVERY_DIAGNOSTIC_V1", "phase": phase,
            "stage": stage, "code": phase+"_"+stage+"_ERROR",
            "route": route, "case": case, "last_verified_six_row": completed,
            "categories": categories, "truncated": truncated, "unavailable": unavailable}


class ListenerLifespanWitness:
    """Observe the actual ASGI lifespan of this listener, not a second app.

    Uvicorn may catch lifespan exceptions internally and set both Events in
    finally. Event setting or a normal Server.run return alone is not proof
    that the original app actually completed startup and shutdown.
    """
    def __init__(self, app, shutdown_requested):
        self.app = app
        self.shutdown_requested = shutdown_requested
        self.stage = "NEW"
        self.failed = False
        self.returned = False

    async def observe(self, scope, receive, send):
        # Preserve the original HTTP/MCP application and exact arguments.
        if scope["type"] != "lifespan":
            return await self.app(scope, receive, send)
        if self.stage != "NEW":
            self.failed = True
            raise RuntimeError("Duplicate listener lifespan")
        self.stage = "AWAIT_STARTUP"

        async def observed_receive():
            try:
                message = await receive()
                kind = message.get("type")
                if kind == "lifespan.startup" and self.stage == "AWAIT_STARTUP":
                    self.stage = "STARTUP"
                elif (kind == "lifespan.shutdown" and self.stage == "STARTED"
                        and self.shutdown_requested() is True):
                    self.stage = "SHUTDOWN"
                else:
                    self.failed = True
                return message
            except BaseException:
                self.failed = True
                raise

        async def observed_send(message):
            try:
                kind = message.get("type")
                next_stage = None
                if kind == "lifespan.startup.complete" and self.stage == "STARTUP":
                    next_stage = "STARTED"
                elif kind == "lifespan.shutdown.complete" and self.stage == "SHUTDOWN":
                    next_stage = "SHUTDOWN_COMPLETE"
                else:
                    # Includes explicit failure, duplicate or out-of-order
                    # messages. Do not log their arbitrary payloads.
                    self.failed = True
                await send(message)
                if next_stage is not None:
                    self.stage = next_stage
            except BaseException:
                self.failed = True
                raise

        try:
            await self.app(scope, observed_receive, observed_send)
        except BaseException:
            self.failed = True
            raise
        else:
            self.returned = True
            if self.stage != "SHUTDOWN_COMPLETE":
                self.failed = True

    def ready(self):
        return self.stage == "STARTED" and not self.failed and not self.returned

    def closed(self):
        return self.stage == "SHUTDOWN_COMPLETE" and not self.failed and self.returned


def listener_lifespan_status(server, *, closed):
    """Require the supported lifespan-on outcome, fail closed if unavailable.

    The application witness supplies positive protocol completion; this
    separate check refuses library-internal failure/forced exit, even if an
    application completion message has already been seen.
    """
    try:
        lifespan = server.lifespan
        return (server.config.lifespan == "on"
                and server.force_exit is False
                and lifespan.startup_failed is False
                and lifespan.shutdown_failed is False
                and lifespan.error_occurred is False
                and lifespan.should_exit is False
                and lifespan.startup_event.is_set() is True
                and lifespan.shutdown_event.is_set() is closed)
    except (AttributeError, TypeError):
        return False


def save_diagnostic(control, value, terminal_name):
    """Separate, exclusive, run/phase/raw-terminal-bound diagnostic record."""
    if not getattr(control, "diagnostics_v11", False):
        return
    from repeatable_dev_control import save as save_record
    control.check_records()
    if value["phase"] != control.phase or terminal_name != (
            "client-terminal.json" if control.phase == "SIX" else "mixed-terminal.json"):
        raise ValueError("Diagnostic phase mismatch")
    bound = dict(value, terminal_sha256=control.receipt_hashes({terminal_name})[terminal_name])
    save_record(control.path / (control.phase.lower() + "-diagnostic.json"),
                {"binding": control.binding(), "raw": bound})
    control.check_records()


STOP_RECOVERY_CONTRACT = "bb3414131f31ec7063914beba73d59eaffb48d47"
SIX_ORDER = tuple((route,case) for case in CASES for route in SIX_ROUTES)


def intent_name(index):
    return f"six-intent-{index:02d}.json"


def intent_record(index, route, case, prefix):
    from repeatable_dev_control import digest
    if type(index) is not int or not 1 <= index <= 18 or SIX_ORDER[index-1] != (route,case):
        raise ValueError("SIX intent position mismatch")
    return {"schema":"SIX_REQUEST_INTENT_V1", "phase":"SIX", "index":index,
            "route":route, "case":case[0], "request":arguments(case),
            "prior_prefix_sha256":digest(prefix)}


def verified_prefix(control, count, *, failed_next=False):
    """Read exact contiguous successful SIX receipts, intents and O1 proofs.

    A prefix is not an outcome. The caller must separately verify authority,
    setup, closure, physical effects, original history and the final live note.
    """
    import repeatable_dev_control as c
    c.require(type(count) is int and 0 <= count <= 18 and type(failed_next) is bool
              and (not failed_next or count<18), "invalid SIX prefix count")
    control.check_records()
    inputs=c.child_role_inputs(control.path,control.start,historical=True)
    c.require(c.observation.is_o1(inputs), "known stop requires exact O1 inputs")
    binding=control.binding()
    rows=SIX_ORDER[:count]
    total=count+int(failed_next)
    names={f"{route}-{case[0]}.json" for route,case in SIX_ORDER[:total]}
    roles={"child-role-"+name for name in names if c.child_roles(name)}
    intents={intent_name(i) for i in range(1,total+1)}
    actual={p.name for p in control.path.iterdir()}
    c.require({n for n in actual if n.startswith("six-intent-")}==intents
              and {n for n in actual if n.startswith(("Direct-","REST-","MCP-"))}==names
              and {n for n in actual if n.startswith(("child-role-Direct-","child-role-REST-","child-role-MCP-"))}==roles,
              "SIX prefix intent/receipt/role inventory mismatch")
    prefix={}
    for index,(route,case) in enumerate(rows,1):
        name=f"{route}-{case[0]}.json"
        intent=intent_name(index)
        row=c.read(control.path/intent)
        c.require(row=={"binding":binding,"raw":intent_record(index,route,case,prefix)},
                  "SIX intent/prefix binding mismatch")
        prefix[intent]=c.digest(row)
        row=c.read(control.path/name)
        c.require(type(row) is dict and set(row)=={"binding","raw"} and row["binding"]==binding
                  and type(row["raw"]) is dict, "SIX original receipt binding missing")
        raw=row["raw"]
        c.require(set(raw)=={"route","case","request","result","build_output","observed_success","source_head","source_tree"}
                  and raw.get("route")==route and raw.get("case")==case[0]
                  and raw.get("source_head")==HEAD and raw.get("source_tree")==TREE
                  and raw.get("request")==arguments(case) and raw.get("observed_success") is True
                  and observed_success(raw.get("result"),case,phase="SIX"), "unqualified SIX original receipt")
        build=raw.get("build_output")
        if case[0]=="S6":
            c.require(type(build) is dict and set(build)=={"path","size","sha256"}
                      and build["path"]=="go-project/bin/app" and type(build["size"]) is int
                      and 0<build["size"]<=64*1024*1024 and c.is_digest(build["sha256"]),
                      "missing SIX original build witness")
        else:
            c.require(build is None,"unexpected SIX build witness")
        prefix[name]=c.digest(row)
        if c.child_roles(name):
            prefix["child-role-"+name]=c.qualified_child_role_hash(control.path,control.start,inputs,name)
    if failed_next:
        from repeatable_dev_workflow import ordinary_nonzero
        route,case=SIX_ORDER[count]
        name=f"{route}-{case[0]}.json";intent=intent_name(count+1)
        row=c.read(control.path/intent)
        c.require(row=={"binding":binding,"raw":intent_record(count+1,route,case,prefix)},
                  "SIX ordinary nonzero intent mismatch")
        prefix[intent]=c.digest(row)
        row=c.read(control.path/name)
        c.require(set(row)=={"binding","raw"} and row["binding"]==binding and type(row["raw"]) is dict,
                  "SIX ordinary nonzero receipt mismatch")
        raw=row["raw"]
        c.require(set(raw)=={"route","case","request","result","build_output","observed_success","source_head","source_tree"}
                  and raw.get("route")==route and raw.get("case")==case[0] and raw.get("source_head")==HEAD
                  and raw.get("source_tree")==TREE and raw.get("request")==arguments(case)
                  and raw.get("observed_success") is False and raw.get("build_output") is None
                  and ordinary_nonzero(raw.get("result"),case,globals()),"SIX ordinary nonzero oracle mismatch")
        prefix[name]=c.digest(row)
        if c.child_roles(name):
            prefix["child-role-"+name]=c.qualified_child_role_hash(control.path,control.start,inputs,name,nonzero=True)
    control.check_records()
    return prefix


def record_intent(control, route, case, index):
    """Exclusive durable intent, immediately before a single native invocation."""
    if not getattr(control,"stop_recovery_v11",False):
        return
    import repeatable_dev_control as c
    c.require(control.phase=="SIX" and not os.path.lexists(control.path/"six-stop.json"),
              "wrong intent phase or existing stop candidate")
    prefix=verified_prefix(control,index-1)
    control.reserve()
    c.save(control.path/intent_name(index),
           {"binding":control.binding(),"raw":intent_record(index,route,case,prefix)})
    # A failed post-write check leaves a conservative unmatched intent.
    control.reserve()


def record_gate_stop(control, count, route, case, reason):
    """Record an actual live decline; not a known terminal or reusable proof."""
    import repeatable_dev_control as c
    c.require(getattr(control,"stop_recovery_v11",False) and control.phase=="SIX"
              and type(count) is int and 0<=count<18 and SIX_ORDER[count]==(route,case)
              and reason in ("STOP","NON_CONTINUE","EOF"),"invalid checkpoint gate")
    prefix=verified_prefix(control,count)
    control.reserve()
    c.save(control.path/"six-stop.json",{"binding":control.binding(),"raw":{
        "schema":"SIX_STOP_CANDIDATE_V1","phase":"SIX","stage":"ADMISSION",
        "reason":reason,"count":count,"next_index":count+1,
        "route":route,"case":case[0],"prefix_sha256":c.digest(prefix)}})
    control.reserve()


PRE_FIRST_STAGES=("MCP_INITIALIZE","MCP_LIST_TOOLS","STATUS_COMPARISON")


def record_pre_first_stop(control,stage,diagnostic):
    """Positive branch inside the official SDK context, before the first gate."""
    import repeatable_dev_control as c
    c.require(getattr(control,"stop_recovery_v11",False) and control.phase=="SIX"
              and stage in PRE_FIRST_STAGES and diagnostic["stage"]==stage
              and diagnostic["last_verified_six_row"]==0 and diagnostic["route"] is None
              and not diagnostic["unavailable"],"unbound pre-request failure")
    prefix=verified_prefix(control,0)
    control.reserve()
    c.save(control.path/"six-stop.json",{"binding":control.binding(),"raw":{
        "schema":"SIX_STOP_CANDIDATE_V1","phase":"SIX","stage":stage,
        "reason":"PRE_REQUEST_FAILURE","count":0,"next_index":1,"route":None,"case":None,
        "prefix_sha256":c.digest(prefix),"diagnostic_sha256":c.digest(diagnostic)}})
    control.reserve()


def record_before_mixed_stop(control):
    """Parent-only positive explicit decline after qualified SIX18 close."""
    import repeatable_dev_control as c
    c.require(getattr(control,"stop_recovery_v11",False) and control.phase=="SIX"
              and not os.path.lexists(control.path/"mixed-entry.json"),"wrong before-MIXED checkpoint")
    prefix=verified_prefix(control,18)
    control.reserve()
    c.save(control.path/"six-stop.json",{"binding":control.binding(),"raw":{
        "schema":"SIX_STOP_CANDIDATE_V1","phase":"SIX","stage":"BEFORE_MIXED",
        "reason":"STOP","count":18,"next_index":19,"route":None,"case":None,
        "prefix_sha256":c.digest(prefix)}})
    control.reserve()


def run(control, prepared_root: Path) -> None:
    # The independently qualified outer controller must hold the common
    # resource lock from before setup through both phases; no standalone use.
    root = control.path
    expires_epoch = control.start["expires_epoch"]
    source = prepared_root / "source"
    reports = root
    if control.phase != "SIX" or prepared_root.resolve(strict=True) != prepared_root:
        raise RuntimeError("Wrong phase or prepared root")
    control.reserve()
    if Path.cwd() != source or source.resolve(strict=True) != source:
        raise RuntimeError("Wrong source checkout")
    if os.path.lexists(reports / "client-start.json"):
        raise RuntimeError("SIX already started; preserve, do not replay")
    def save(path, data):
        if path.parent != reports:
            raise RuntimeError("Wrong receipt directory")
        control.record_six(path.name, data)
    deadline = time.monotonic() + 45 * 60
    os.umask(0o077)
    save(reports / "client-start.json", {"head": HEAD, "tree": TREE,
        "grade": "LOCAL_DEV_OBSERVATION", "expires_epoch": expires_epoch,
        "case_ids": [c[0] for c in CASES], "routes": ["Direct", "REST", "MCP"],
        "expected_s3_input_sha256": {"Pipfile": S3_PIPFILE_SHA256,
            "Pipfile.lock": S3_LOCK_SHA256, "test_fixture.py": S3_FIXTURE_SHA256},
        "s3": "PLANNED_NOT_RUN", "mixed": "NOT_RUN", "actual_native_authority": "EXTERNAL_OWNER_DECISION_REQUIRED",
        **({"stop_recovery_contract":STOP_RECOVERY_CONTRACT} if getattr(control,"stop_recovery_v11",False) else {})})
    control.reserve()
    service = None
    server = None
    thread = None
    sock = None
    results = 0
    terminal = "UNKNOWN"
    error_class = None
    build_parent_ids = None
    stage = "CLIENT_SETUP"
    route_at = case_at = None
    diagnostic = None
    stopped = False
    context_exit_ok = False
    service_closed = False
    # Only the target itself may publish normal completion. join() is a
    # synchronization/cessation observation, not exception propagation.
    listener_result = None
    listener_shutdown_requested = False
    listener_completed = False
    lifespan_witness = None
    qualified_listener = getattr(control,"stop_recovery_v11",False)

    def listener_target(server, sockets):
        nonlocal listener_result
        try:
            server.run(sockets=sockets)
            if not (listener_shutdown_requested and server.should_exit is True
                    and server.started is True and lifespan_witness is not None
                    and lifespan_witness.closed()
                    and listener_lifespan_status(server, closed=True)):
                raise RuntimeError("Listener lifespan normal shutdown not established")
            listener_result = (True,None,None)
        except BaseException as exc:
            # Do not hand raw exceptions/tracebacks across threads and do not
            # allow threading.excepthook to print their messages or arguments.
            where = "PHASE_CLOSE" if listener_shutdown_requested else (
                "LISTENER_SERVE" if server.started else "LISTENER_READY")
            try:
                detail=diagnostic_snapshot(exc,phase="SIX",stage=where)
                listener_result=(False,exception_category(exc),detail)
            except BaseException:
                # Failure to diagnose is itself indeterminate, not closure.
                listener_result=(False,"OTHER",{"schema":"STOP_RECOVERY_DIAGNOSTIC_V1",
                    "phase":"SIX","stage":where,"code":"SIX_"+where+"_ERROR",
                    "route":None,"case":None,"last_verified_six_row":0,"categories":[],
                    "truncated":False,"unavailable":True})

    def require_listener_ready():
        if (thread is None or not thread.is_alive() or not server.started
                or (qualified_listener and (listener_result is not None
                    or server.should_exit is not False
                    or lifespan_witness is None or not lifespan_witness.ready()
                    or not listener_lifespan_status(server, closed=False)))):
            raise RuntimeError("Listener no longer ready")

    token = secrets.token_urlsafe(32)  # fresh synthetic local-only token; never print

    def admit_next(route: str, case: tuple) -> bool:
        # Manual stop without a signal; recheck deadline/readiness AFTER input.
        nonlocal stage, route_at, case_at, stopped
        stage, route_at, case_at = "ADMISSION", route, case[0]
        decline = None
        try:
            labelled_admission(control, route, case, row=results + 1)
        except AdmissionDeclined as exc:
            if not getattr(control,"stop_recovery_v11",False):
                raise
            decline = exc.category
        if hasattr(control,"admission_check"):
            control.admission_check()
        control.reserve()
        # This only constrains this client; not a product permission or hard OS cap.
        if time.monotonic() + 300 > deadline or time.time() + 300 > expires_epoch:
            raise RuntimeError("Budget or expiry reserve insufficient")
        require_listener_ready()
        if service.info()["exec_policy"]["mvp_readiness"]["six_command_apply"] != "eligible":
            raise RuntimeError("Ordinary product readiness not eligible")
        if case[0] == "S6":
            if build_parent_ids is None:
                raise RuntimeError("Build parents not established")
            with build_parent_fds(prepared_root, build_parent_ids):
                pass
        if decline is not None:
            record_gate_stop(control,results,route,case,decline)
            stopped = True
            return False
        return True

    def record(route: str, case: tuple, result: dict) -> bool:
        nonlocal results, terminal, stage, error_class, diagnostic
        stage = "RECEIPT_ROLE_QUALIFICATION"
        cid, cwd, argv = case
        ok = observed_success(result, case, phase="SIX")
        build = None
        if cid == "S6" and ok:
            try:
                if build_parent_ids is None:
                    raise ValueError("Build parents not established")
                build = build_output_digest(prepared_root, build_parent_ids)
            except (OSError, ValueError):
                ok = False
                build = {"path": "go-project/bin/app", "status": "OUTPUT_IDENTITY_UNVERIFIED"}
        # An actual normal child exit is the product witness, not descendant cleanup.
        save(reports / f"{route}-{cid}.json", {"route": route, "case": cid,
            "request": arguments(case), "result": result, "build_output": build,
            "observed_success": ok, "source_head": HEAD, "source_tree": TREE})
        if not ok:
            if (type(result) is dict and result.get("status") == "exited" and result.get("executed") is True
                    and type(result.get("exit_code")) is int
                    and result.get("pipe_reader_finished") is True):
                terminal = "FAILED"
            if getattr(control,"stop_recovery_v11",False):
                # A returned receipt can leave the SDK context normally.
                # Only the unchanged ordinary-nonzero oracle qualifies FAIL.
                # An exception during context unwind/close remains UNKNOWN.
                failure=RuntimeError("Unexpected product receipt; stop, preserve, no retry")
                error_class=exception_category(failure)
                diagnostic=diagnostic_snapshot(failure,phase="SIX",stage=stage,
                    route=route,case=cid,completed=results)
                return False
            raise RuntimeError("Unexpected product receipt; stop, preserve, no retry")
        results += 1
        print(f"QUALIFIED_ROW run={control.start['run_id']} phase=SIX row={results:02d}/18 "
              f"route={route} case={cid}", flush=True)
        return True

    async def exercise() -> None:
        nonlocal stage, stopped, diagnostic, error_class
        stage = "SDK_CONTEXT"
        if hasattr(control,"sdk_check_loaded"):
            control.sdk_check_loaded()
        base = f"http://127.0.0.1:{PORT}"
        headers = {"Authorization": "Bearer " + token}
        async with httpx2.AsyncClient(base_url=base, headers=headers,
                trust_env=False, follow_redirects=False,
                timeout=httpx2.Timeout(5.0, read=140.0)) as http:
            async with streamable_http_client(base + "/mcp", http_client=http) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    try:
                        stage = "MCP_INITIALIZE"
                        await session.initialize()
                        stage = "MCP_LIST_TOOLS"
                        tools = {tool.name for tool in (await session.list_tools()).tools}
                        if not {"run_command", "gateway_info", "list_workspaces"} <= tools:
                            raise RuntimeError("Required official tools unavailable")
                        stage = "STATUS_COMPARISON"
                        rest_info = await http.get("/info")
                        sdk_info = await session.call_tool("gateway_info", {})
                        if (rest_info.status_code != 200 or sdk_info.is_error is True
                                or sdk_info.structured_content != rest_info.json()
                                or rest_info.json() != service.info()):
                            raise RuntimeError("Same-service REST/MCP status mismatch")
                    except Exception as exc:
                        # Only inside the established SDK context. An entry,
                        # unwind or cleanup exception is never a known stop.
                        if not getattr(control,"stop_recovery_v11",False) or stage not in PRE_FIRST_STAGES:
                            raise
                        error_class=exception_category(exc)
                        diagnostic=diagnostic_snapshot(exc,phase="SIX",stage=stage,completed=0)
                        record_pre_first_stop(control,stage,diagnostic)
                        stopped=True
                        stage="PHASE_CLOSE"
                        return
                    for case in CASES:
                        if not admit_next("Direct", case):
                            stage = "PHASE_CLOSE"
                            return
                        args = arguments(case)
                        control.begin_child_observation(f"Direct-{case[0]}.json")
                        record_intent(control,"Direct",case,results+1)
                        stage = "REQUEST_IN_FLIGHT"
                        if qualified_listener:
                            require_listener_ready()
                        # Same ordinary service, actual native worker, not fake.
                        value = service.invoke_exec("a", args["cwd"], args["argv"],
                            timeout_seconds=120, dry_run=False)
                        control.finish_child_observation(f"Direct-{case[0]}.json")
                        if not record("Direct", case, value):
                            stage = "PHASE_CLOSE"
                            return
                        if not admit_next("REST", case):
                            stage = "PHASE_CLOSE"
                            return
                        control.begin_child_observation(f"REST-{case[0]}.json")
                        record_intent(control,"REST",case,results+1)
                        stage = "REQUEST_IN_FLIGHT"
                        if qualified_listener:
                            require_listener_ready()
                        response = await http.post("/run", json=args)
                        control.finish_child_observation(f"REST-{case[0]}.json")
                        if response.status_code != 200:
                            save(reports / f"REST-{case[0]}.json", {"request": args,
                                "http_status": response.status_code, "body": response.text})
                            raise RuntimeError("REST refused or failed; stop")
                        if not record("REST", case, response.json()):
                            stage = "PHASE_CLOSE"
                            return
                        if not admit_next("MCP", case):
                            stage = "PHASE_CLOSE"
                            return
                        control.begin_child_observation(f"MCP-{case[0]}.json")
                        record_intent(control,"MCP",case,results+1)
                        stage = "REQUEST_IN_FLIGHT"
                        if qualified_listener:
                            require_listener_ready()
                        reply = await session.call_tool("run_command", args)
                        control.finish_child_observation(f"MCP-{case[0]}.json")
                        if reply.is_error is True or type(reply.structured_content) is not dict:
                            save(reports / f"MCP-{case[0]}.json", {"request": args,
                                "reply": reply.model_dump(mode="json")})
                            raise RuntimeError("MCP refused or failed; stop")
                        if not record("MCP", case, reply.structured_content):
                            stage = "PHASE_CLOSE"
                            return
                    stage = "PHASE_CLOSE"

    try:
        # Import only inside tracked client setup. No product import on module load.
        sys.path.insert(0, str(source))
        import httpx2
        import uvicorn
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        from gateway.http_multi import create_multi_app
        from gateway.workspaces import WorkspaceService
        from gateway.workspaces_config import parse_workspace_config
        if time.monotonic() + 300 > deadline or time.time() + 300 > expires_epoch:
            raise RuntimeError("Budget or expiry reserve insufficient")
        # Capture the actual private parent IDs once before any positive request.
        control.reserve()
        build_parent_ids = build_parent_identity(prepared_root)
        # Bind the precise test-only address/port before starting the ordinary
        # service. No fallback port or real existing Gateway is used.
        stage = "LISTENER_SETUP"
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", PORT))
        sock.listen(32)
        sock.setblocking(False)
        if hasattr(control,"admission_check"):
            control.admission_check(fresh=True)
        stage = "SERVICE_SETUP"
        service = WorkspaceService(parse_workspace_config(config(root, prepared_root)), config_dir=root / "private")
        app = create_multi_app(service, port=PORT, token=token, enable_mcp=True)
        # Existing admitted imports and the actual app are now loaded. The
        # prospective profile must bind their real SDK before listener serving
        # or any streamable HTTP / ClientSession communication.
        if hasattr(control,"sdk_before_use"):
            control.sdk_before_use(ClientSession,streamable_http_client,httpx2.AsyncClient)
        if qualified_listener:
            lifespan_witness = ListenerLifespanWitness(app, lambda: listener_shutdown_requested)
            app = lifespan_witness.observe
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
            lifespan="on", interface="asgi3" if qualified_listener else "auto",
            access_log=False, proxy_headers=False, log_level="warning"))
        if qualified_listener:
            thread = threading.Thread(target=listener_target,
                                      kwargs={"server":server,"sockets":[sock]},daemon=False)
        else:
            # Old unmodified receipt grade/fixtures are not V1.1 stop proof.
            thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=False)
        thread.start()
        stage = "LISTENER_READY"
        ready_until = time.monotonic() + 20
        while not server.started:
            if not thread.is_alive() or (qualified_listener and listener_result is not None) or time.monotonic() > ready_until:
                raise RuntimeError("Test listener failed to start")
            time.sleep(0.05)
        if qualified_listener:
            require_listener_ready()
        asyncio.run(exercise())
        context_exit_ok = True
        if getattr(control,"stop_recovery_v11",False):
            terminal = "STOP_CANDIDATE" if stopped else ("COMPLETED" if results==18 else terminal)
        else:
            terminal = "STOP_CANDIDATE" if stopped else ("COMPLETED" if results==18 else "FAILED")
    except BaseException as exc:
        # No new requests, no replay, no signal, no reset. An ambiguous
        # transport/child outcome remains UNKNOWN; preserve private receipts.
        error_class = exception_category(exc)
        diagnostic = diagnostic_snapshot(exc, phase="SIX", stage=stage,
                                         route=route_at, case=case_at, completed=results)
        if terminal != "FAILED" or getattr(control,"stop_recovery_v11",False):
            terminal = "UNKNOWN"
    finally:
        listener_stopped = False
        close_error = None
        try:
            control.discard_child_observation()
            # Ordinary graceful service/listener shutdown, not process-tree cleanup.
            # Never kill or force close a running original child.
            if server is not None:
                listener_shutdown_requested = True
                server.should_exit = True
            if thread is not None:
                thread.join(timeout=20)
            listener_stopped = thread is None or not thread.is_alive()
            if qualified_listener and thread is not None:
                # Only read a completed target result after join and proven
                # thread cessation. No result, failure or timeout is UNKNOWN.
                listener_completed=(listener_stopped and listener_result is not None
                                    and listener_result[0] is True)
                if not listener_completed:
                    terminal="UNKNOWN"
                    if listener_stopped and listener_result is not None and listener_result[0] is False:
                        error_class=listener_result[1]
                        diagnostic=dict(listener_result[2],last_verified_six_row=results)
                    else:
                        error_class="RuntimeError"
                        diagnostic=diagnostic_snapshot(RuntimeError(),phase="SIX",stage="PHASE_CLOSE",
                                                       route=route_at,case=case_at,completed=results)
            if listener_stopped:
                if sock is not None:
                    sock.close()
                if service is not None:
                    service.close()
                    service_closed = True
            else:
                terminal = "UNKNOWN"
                diagnostic = diagnostic_snapshot(RuntimeError(), phase="SIX", stage="PHASE_CLOSE",
                                                 route=route_at, case=case_at, completed=results)
        except BaseException as exc:
            if not getattr(control, "diagnostics_v11", False):
                raise
            close_error = exc
            terminal = "UNKNOWN"
            error_class = exception_category(exc)
            diagnostic = diagnostic_snapshot(exc, phase="SIX", stage="PHASE_CLOSE",
                                             route=route_at, case=case_at, completed=results)
        save(reports / "client-terminal.json", {"terminal": terminal,
            "observed_success_count": results, "expected": 18,
            "s3_observed_success_count": max(0, min(3, results - 6)),
            "s3": "OBSERVED_SUCCESS" if results >= 9 else "NOT_COMPLETE",
            "mixed": "NOT_RUN", "error_class": error_class,
            "listener_stopped": listener_stopped, "descendant_cleanup": "NOT_PROVEN",
            "source_closure": "NOT_EXHAUSTIVELY_ATTESTED", "formal_acceptance": "NOT_RUN",
            **({"context_exit_ok":context_exit_ok,"service_closed":service_closed,
                "listener_completed":listener_completed}
               if qualified_listener else {})})
        if diagnostic is not None:
            save_diagnostic(control, diagnostic, "client-terminal.json")
        if close_error is not None:
            # Preserve the unresolved original close failure; no later phase.
            raise close_error
    print("DEV_OBSERVATION=" + terminal, "SUCCESS_COUNT=" + str(results), flush=True)


if __name__ == "__main__":
    # Deliberately no automatic operation on script execution or import.
    print("NONOPERATIVE CANDIDATE: invoke run() only under the approved manual event.")
