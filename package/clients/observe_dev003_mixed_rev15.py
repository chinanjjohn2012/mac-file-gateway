"""Rev1.5 repeatable MIXED development client, not qualified or a grant.

Use only after the separately authorized SIX18 phase and its ordinary service
shutdown. The operator binds the source, inputs, authority, shared deadline,
new MIXED fixture and private state before any execution. No setup, retry,
state reset, forced cleanup, remote Git, or historical UNKNOWN experiment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time

HEAD = "033827f02aa63ea39bac962bab80d17d58760caa"
TREE = "102cdd23d1fdaf2889761fd146cde67c9f851965"
SIX_SHA256 = "8e6c50cb158adcd22d39229137782bad517f704441b87393ded6b322d18a97dd"
ROUTES = ("Direct", "REST", "MCP")
S1 = ("S1", "py-direct", ("python", "-m", "pytest", "-q"))
SAFE = "py-direct/safe.txt"
STARTED = "py-direct/native-started.marker"
SAW = "py-direct/native-saw-during.marker"


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def private_bytes(path: Path, limit=2 * 1024 * 1024):
    # Bounded reads of already bound, private synthetic files only. No
    # adversarial same-UID race or complete path/loaded-source proof claimed.
    need(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
         "Unexpected parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and before.st_uid == os.geteuid() and not (before.st_mode & 0o077)
             and 0 <= before.st_size <= limit, "Not a bounded private file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(fd)
        live = path.lstat()
        def ident(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                    s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(len(raw) == before.st_size and ident(before) == ident(after) == ident(live),
             "File changed during read")
        return raw
    finally:
        os.close(fd)


def receipt(path, control):
    raw = private_bytes(path)
    value = json.loads(raw)
    need(type(value) is dict and set(value) == {"binding", "raw"}
         and value["binding"] == control.binding()
         and type(value["raw"]) is dict, "Wrong-run receipt")
    return value["raw"], digest(raw)


def six_receipts(control, six: dict, six_path: Path, *, checkpoint_only=False):
    """Original full SIX oracle; a checkpoint check never admits MIXED."""
    need(type(checkpoint_only) is bool,"invalid SIX verification purpose")
    reports = control.path
    expires_epoch = control.start["expires_epoch"]
    control.check_records()
    need(six["HEAD"] == HEAD and six["TREE"] == TREE
         and digest(private_bytes(six_path)) == SIX_SHA256,
         "SIX source identity mismatch")
    cases = six["CASES"]
    need(tuple(c[0] for c in cases) == tuple(f"S{i}" for i in range(1, 7))
         and cases[0] == S1, "Unexpected SIX rows")
    start, start_hash = receipt(reports / "client-start.json", control)
    terminal, terminal_hash = receipt(reports / "client-terminal.json", control)
    need(start.get("head") == HEAD and start.get("tree") == TREE
         and start.get("expires_epoch") == expires_epoch
         and start.get("grade") == "LOCAL_DEV_OBSERVATION"
         and start.get("case_ids") == [c[0] for c in cases]
         and start.get("routes") == list(ROUTES)
         and start.get("expected_s3_input_sha256") == {
             "Pipfile": six["S3_PIPFILE_SHA256"],
             "Pipfile.lock": six["S3_LOCK_SHA256"],
             "test_fixture.py": six["S3_FIXTURE_SHA256"]}, "SIX start mismatch")
    need(terminal.get("terminal") == "COMPLETED"
         and type(terminal.get("observed_success_count")) is int
         and type(terminal.get("expected")) is int
         and terminal["observed_success_count"] == terminal["expected"] == 18
         and type(terminal.get("s3_observed_success_count")) is int
         and terminal["s3_observed_success_count"] == 3
         and terminal.get("s3") == "OBSERVED_SUCCESS"
         and terminal.get("error_class") is None
         and terminal.get("listener_stopped") is True
         and terminal.get("mixed") == "NOT_RUN"
         and terminal.get("descendant_cleanup") == "NOT_PROVEN"
         and terminal.get("formal_acceptance") == "NOT_RUN", "SIX not completed")
    hashes = {"client-start.json": start_hash, "client-terminal.json": terminal_hash}
    for case in cases:
        for route in ROUTES:
            name = f"{route}-{case[0]}.json"
            data, raw_hash = receipt(reports / name, control)
            need(type(data) is dict and data.get("case") == case[0]
                 and data.get("route") == route and data.get("source_head") == HEAD
                 and data.get("source_tree") == TREE
                 and data.get("request") == six["arguments"](case)
                 and data.get("observed_success") is True
                 and six["observed_success"](data.get("result"), case, phase="SIX"),
                 "Invalid SIX case: " + name)
            build = data.get("build_output")
            if case[0] == "S6":
                need(type(build) is dict and build.get("path") == "go-project/bin/app"
                     and type(build.get("size")) is int and 0 < build["size"] <= 64 * 1024 * 1024
                     and type(build.get("sha256")) is str
                     and re.fullmatch(r"[0-9a-f]{64}", build["sha256"]),
                     "Missing SIX build witness")
            else:
                need(build is None, "Unexpected build receipt")
            hashes[name] = raw_hash
    need(hashes == control.six_hashes(), "SIX receipt inventory mismatch")
    if "stop_recovery_contract" in start:
        need(start["stop_recovery_contract"]==six["STOP_RECOVERY_CONTRACT"]
             and terminal.get("service_closed") is True and terminal.get("context_exit_ok") is True
             and terminal.get("listener_completed") is True,
             "unknown SIX intent contract or incomplete listener close")
        prefix=six["verified_prefix"](control,18)
        if checkpoint_only:
            from repeatable_dev_control import digest as canonical_digest
            stop,_=receipt(reports/"six-stop.json",control)
            need(stop=={"schema":"SIX_STOP_CANDIDATE_V1","phase":"SIX","stage":"BEFORE_MIXED",
                 "reason":"STOP","count":18,"next_index":19,"route":None,"case":None,
                 "prefix_sha256":canonical_digest(prefix)},"invalid completed SIX checkpoint")
        else:
            need(not os.path.lexists(reports/"six-stop.json"),"existing SIX stop forbids MIXED")
    else:
        need(not checkpoint_only and not getattr(control,"stop_recovery_v11",False)
             and not any(p.name.startswith("six-intent-") for p in reports.iterdir()),
             "missing SIX intent contract")
    return hashes


def config(root: Path):
    return {"schema_version": 2,
            "server": {"port": 18765, "transport": "http",
                       "exec": {"enabled": True}, "git": {"enabled": True}},
            "workspaces": {"a": {"root": str(root / "mixed" / "workspace"),
                "exec": {"enabled": True, "paths": ["py-direct"],
                         "runners": ["py-direct=direct"]},
                "write": {"enabled": True, "paths": [SAFE]},
                "git": {"allowed_commands": ["status"]}}}}


def owner_snapshot(service, active):
    value = service._lbe_owner.snapshot()
    need(value.get("unavailable") is False and value.get("closing") is False
         and type(value.get("running_direct_children")) is int
         and type(value.get("reserved_slots")) is int
         and value["running_direct_children"] == value["reserved_slots"] == active,
         "Original child owner state mismatch")
    return value


def git_file(service, workspace, reports, save, phase, before, after,
             check_budget, during=False):
    # Each returned raw result is preserved BEFORE checking its oracle.
    before_stage,after_stage={"before":("INITIAL","BEFORE"),
        "during":("OVERLAP_BEFORE","OVERLAP_DURING"),
        "after":("DURING_COMPLETE","AFTER")}[phase]
    check_budget(before_stage)
    git = service.invoke_git("a", "status", cwd=".", timeout_seconds=10, dry_run=False)
    save(reports / f"mixed-{phase}-git.json", git)
    need(type(git) is dict and git.get("workspace") == "a"
         and git.get("command") == "status" and git.get("cwd") == "."
         and git.get("dry_run") is False and git.get("execute_started") is True
         and git.get("repository_checked") is True and git.get("remote_checked") is False
         and type(git.get("exit_code")) is int and git["exit_code"] == 0
         and git.get("timed_out") is False and git.get("output_truncated") is False
         and git.get("cleanup_status") == "complete", "Git status failed")
    if during:
        save(reports / "mixed-owner-after-git.json", owner_snapshot(service, 1))
    check_budget(before_stage)
    previous = service.invoke("a", "read_file", SAFE)
    save(reports / f"mixed-{phase}-read-before.json", previous)
    need(private_bytes(workspace / SAFE, 64) == before.encode()
         and previous.get("file_sha256") == digest(before.encode())
         and previous.get("workspace") == "a" and previous.get("path") == SAFE
         and previous.get("truncated") is False, "File before mismatch")
    check_budget(before_stage)
    write = service.invoke("a", "write_file", SAFE, after,
                           previous["file_sha256"], dry_run=False)
    save(reports / f"mixed-{phase}-write.json", write)
    need(write.get("workspace") == "a" and write.get("path") == SAFE
         and write.get("dry_run") is False and write.get("applied") is True
         and write.get("changed") is True and write.get("old_sha256") == digest(before.encode())
         and write.get("new_sha256") == digest(after.encode()), "File write failed")
    check_budget(after_stage)
    current = service.invoke("a", "read_file", SAFE)
    save(reports / f"mixed-{phase}-read-after.json", current)
    need(private_bytes(workspace / SAFE, 64) == after.encode()
         and current.get("file_sha256") == digest(after.encode())
         and current.get("workspace") == "a" and current.get("path") == SAFE
         and current.get("truncated") is False, "File after mismatch")


def run(control, prepared_root: Path, *, six: dict, six_path: Path):
    """Explicit invocation only through the qualified same-run outer controller."""
    root = control.path
    reports = root
    expires_epoch = control.start["expires_epoch"]
    workspace = root / "mixed" / "workspace"
    source = prepared_root / "source"
    need(control.phase == "MIXED" and Path.cwd() == source
         and prepared_root.resolve(strict=True) == prepared_root
         and source.resolve(strict=True) == source, "Wrong phase/source")
    control.reserve()
    need(not os.path.lexists(reports / "mixed-start.json")
         and not os.path.lexists(reports / "mixed-terminal.json"), "MIXED already attempted")
    hashes = six_receipts(control, six, six_path)
    deadline = time.monotonic() + 20 * 60
    def save(path, data):
        need(path.parent == reports, "Wrong receipt directory")
        control.record_mixed(path.name, data)
    def check_budget(stage):
        if getattr(control,"stop_recovery_v11",False):
            need(not os.path.lexists(reports/"six-stop.json"),"SIX stop forbids MIXED effects")
        if hasattr(control,"admission_check"):
            control.admission_check(mixed_stage=stage)
        control.reserve()
        if stage in ("OVERLAP_BEFORE","OVERLAP_DURING"):
            control.require_during_observation()
        need(time.monotonic() + 300 <= deadline and time.time() + 300 <= expires_epoch,
             "MIXED budget reserve insufficient")
    stage="CLIENT_SETUP"
    try:
        check_budget("INITIAL")
        need(private_bytes(workspace / SAFE, 64) == b"INITIAL\n"
             and not os.path.lexists(workspace / STARTED)
             and not os.path.lexists(workspace / SAW), "MIXED fixture not fresh")
        stage="ADMISSION"
        print(six["action_label"](control, "MIXED", S1), flush=True)
        six["operator_admission"]("MIXED", S1)
        check_budget("INITIAL")
    except BaseException as exc:
        if not getattr(control,"stop_recovery_v11",False):
            raise
        # MIXED partial or initial declines are never a known SIX stop.
        # No service was constructed. No invented MIXED start or effects.
        save(reports/"mixed-terminal.json",{"terminal":"UNKNOWN","phases":[],
            "error_class":six["exception_category"](exc),"service_closed":False,
            "overlap_witnessed":False,"native_s1":"NOT_QUALIFIED",
            "historical_unknown_native":"NOT_RUN","descendant_cleanup":"NOT_PROVEN",
            "source_closure":"NOT_EXHAUSTIVELY_ATTESTED","formal_acceptance":"NOT_RUN"})
        six["save_diagnostic"](control,six["diagnostic_snapshot"](exc,phase="MIXED",stage=stage,
            route="MIXED",case="S1",completed=18),"mixed-terminal.json")
        return
    os.umask(0o077)
    save(reports / "mixed-start.json", {"head": HEAD, "tree": TREE,
        "grade": "LOCAL_DEV_OBSERVATION", "expires_epoch": expires_epoch,
        "six_receipt_hashes": hashes, "routes": ["Direct"],
        "scope": "S1+Git status+File write before/during/after"})
    service = thread = None
    done = threading.Event()
    outcome = {}
    phases = []
    terminal = "UNKNOWN"
    error_class = None
    closed = False
    diagnostic = None
    stage, group = "CLIENT_SETUP", "MIXED"
    try:
        # Existing production implementation; no injected inventory, worker,
        # launcher, or Git runner. Private state must already be provisioned.
        control.reserve()
        sys.path.insert(0, str(source))
        from gateway.workspaces import WorkspaceService
        from gateway.workspaces_config import parse_workspace_config
        if hasattr(control,"admission_check"):
            control.admission_check(fresh=True,mixed_stage="INITIAL")
        stage = "SERVICE_SETUP"
        service = WorkspaceService(parse_workspace_config(config(root)),
                                   config_dir=root / "mixed" / "private")
        need(service.info()["exec_policy"]["mvp_readiness"]["six_command_apply"] == "eligible",
             "MIXED not eligible")
        save(reports / "mixed-owner-before.json", owner_snapshot(service, 0))
        stage = "GROUP_BEFORE"
        git_file(service, workspace, reports, save, "before", "INITIAL\n", "BEFORE\n", check_budget)
        phases.append("before")
        stage, group = "ADMISSION", "MIXED-native"
        print(six["action_label"](control, "MIXED-native", S1), flush=True)
        six["operator_admission"]("MIXED-native", S1)
        check_budget("BEFORE")
        control.begin_child_observation("mixed-native-s1.json")
        def native():
            try:
                outcome["value"] = service.invoke_exec("a", "py-direct", list(S1[2]),
                                                       timeout_seconds=120, dry_run=False)
            except BaseException as exc:
                outcome["error_class"] = six["exception_category"](exc)
                outcome["diagnostic"] = six["diagnostic_snapshot"](
                    exc, phase="MIXED", stage="REQUEST_IN_FLIGHT", route="MIXED-native", case="S1", completed=18)
            finally:
                try:
                    control.finish_child_observation("mixed-native-s1.json")
                except BaseException as exc:
                    if not getattr(control,"stop_recovery_v11",False):
                        raise
                    # No unhandled thread traceback or after-group admission
                    # on an unresolved original role observation.
                    outcome.setdefault("error_class",six["exception_category"](exc))
                    outcome.setdefault("diagnostic",six["diagnostic_snapshot"](
                        exc,phase="MIXED",stage="RECEIPT_ROLE_QUALIFICATION",route="MIXED-native",case="S1",completed=18))
                finally:
                    done.set()
        thread = threading.Thread(target=native, daemon=False, name="DEV003-MIXED-S1")
        stage = "REQUEST_IN_FLIGHT"
        thread.start()
        from repeatable_dev_workflow import ordinary_nonzero
        def failed_child(result):
            # Called only after the actual original child completed normally,
            # with no partial File/Git operation or exceptional waiter path.
            if not ordinary_nonzero(result,S1,six):return False
            expected='DURING\n' if phases==['before','during'] else 'BEFORE\n'
            values={}
            for key,rel in (('safe',SAFE),('started',STARTED),('saw',SAW)):
                p=workspace/rel
                values[key]=private_bytes(p,64).decode('ascii') if os.path.lexists(p) else None
            need(values['safe']==expected and values['started'] in (('STARTED\n',) if len(phases)==2 else (None,'STARTED\n'))
                 and values['saw'] in ((None,'SAW_DURING\n') if len(phases)==2 else (None,)), 'ordinary failure effects incompatible')
            save(reports/'mixed-failure-effects.json',values)
            control.require_failed_child_observation('mixed-native-s1.json')
            return True
        stage = "OVERLAP"
        until = time.monotonic() + 20
        early=False
        while True:
            if done.is_set():
                thread.join(timeout=135)
                need(not thread.is_alive() and 'value' in outcome and "error_class" not in outcome,'Native result unresolved')
                result=outcome['value']
                save(reports/'mixed-native-s1.json',{'request':six['arguments'](S1),'result':result})
                save(reports/'mixed-owner-after.json',owner_snapshot(service,0))
                need(failed_child(result),'S1 start not witnessed')
                terminal='FAILED';early=True;break
            need(time.monotonic() < until, "S1 start not witnessed")
            try:
                size = (workspace / STARTED).lstat().st_size
            except FileNotFoundError:
                size = 0
            if size:
                break
            time.sleep(0.05)
        if not early:
            need(not done.is_set() and private_bytes(workspace / STARTED, 64) == b"STARTED\n",
                 "S1 start invalid")
            save(reports / "mixed-owner-during.json", owner_snapshot(service, 1))
            # The fixed overlap fixture remains the actual success witness.
            stage = "GROUP_DURING"
            git_file(service, workspace, reports, save, "during", "BEFORE\n", "DURING\n",
                     check_budget, during=True)
            phases.append("during")
            thread.join(timeout=135)
            need(not thread.is_alive() and "value" in outcome and "error_class" not in outcome, "Native result unresolved")
            stage = "RECEIPT_ROLE_QUALIFICATION"
            result = outcome["value"]
            save(reports / "mixed-native-s1.json", {"request": six["arguments"](S1), "result": result})
            save(reports / "mixed-owner-after.json", owner_snapshot(service, 0))
            if failed_child(result):
                terminal='FAILED'
            else:
                need(six["observed_success"](result, S1, phase="MIXED")
                     and private_bytes(workspace / SAW, 64) == b"SAW_DURING\n", "Native overlap not witnessed")
                stage, group = "ADMISSION", "MIXED-after"
                print(six["action_label"](control, "MIXED-after", S1), flush=True)
                six["operator_admission"]("MIXED-after", S1)
                stage = "GROUP_AFTER"
                git_file(service, workspace, reports, save, "after", "DURING\n", "AFTER\n", check_budget)
                phases.append("after")
                terminal = "COMPLETED"
    except BaseException as exc:
        error_class = six["exception_category"](exc)
        diagnostic = six["diagnostic_snapshot"](exc, phase="MIXED", stage=stage,
                                                 route=group, case="S1", completed=18)
        if getattr(control,"stop_recovery_v11",False):
            terminal="UNKNOWN"
    finally:
        # No new work, retry, signal, or forced cleanup. Natural completion
        # may outlast a failed waiter; never claim a descendant-tree cleanup.
        cleanup_error=None
        try:
            if thread is not None and thread.is_alive():
                thread.join(timeout=135)
            if "value" in outcome and not os.path.lexists(reports / "mixed-native-s1.json"):
                save(reports / "mixed-native-s1.json", {"request": six["arguments"](S1),
                                                        "result": outcome["value"]})
            control.discard_child_observation()
            if "error_class" in outcome:
                save(reports / "mixed-native-error.json", {"error_class": outcome["error_class"]})
        except BaseException as exc:
            if not getattr(control,"stop_recovery_v11",False):
                raise
            cleanup_error=exc;terminal="UNKNOWN"
            error_class=six["exception_category"](exc)
            diagnostic=six["diagnostic_snapshot"](exc,phase="MIXED",stage="PHASE_CLOSE",route=group,case="S1",completed=18)
        if service is not None and (thread is None or not thread.is_alive()):
            try:
                service.close()
                closed = True
            except BaseException as exc:
                error_class = six["exception_category"](exc)
                diagnostic = six["diagnostic_snapshot"](exc, phase="MIXED", stage="PHASE_CLOSE",
                                                         route=group, case="S1", completed=18)
                terminal = "UNKNOWN"
        if not closed:
            terminal = "UNKNOWN"
        save(reports / "mixed-terminal.json", {"terminal": terminal, "phases": phases,
            "error_class": error_class, "service_closed": closed,
            "overlap_witnessed": terminal == "COMPLETED" and closed,
            "native_s1": "OBSERVED_SUCCESS" if terminal == "COMPLETED" and closed else ("OBSERVED_FAILURE" if terminal=="FAILED" and closed else "NOT_QUALIFIED"),
            "historical_unknown_native": "NOT_RUN", "descendant_cleanup": "NOT_PROVEN",
            "source_closure": "NOT_EXHAUSTIVELY_ATTESTED", "formal_acceptance": "NOT_RUN"})
        if "diagnostic" in outcome and (diagnostic is None or diagnostic["stage"]!="PHASE_CLOSE"):
            # Preserve a directly observed close error, if any.
            diagnostic = outcome["diagnostic"]
        if diagnostic is not None:
            six["save_diagnostic"](control, diagnostic, "mixed-terminal.json")
        if cleanup_error is not None:
            raise cleanup_error


if __name__ == "__main__":
    print("NONOPERATIVE CANDIDATE: no automatic execution")
