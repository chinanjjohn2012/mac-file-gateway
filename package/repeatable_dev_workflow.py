"""Rev1.5 DEV orchestration. Development candidate; no automatic entrypoint.

The adapter must be separately qualified and actually authorized. This module
orders existing controls/clients; it does not authenticate Owner, qualify a
host, start processes, or turn diagnostic output into admission authority.
"""
from __future__ import annotations

from repeatable_dev_control import digest, is_digest, new_run, qualified_phase_role_hashes, read, require, save
from repeatable_dev_fixtures import check_h1_outputs, fresh_layout, inspect_workspace, preserve_outputs
from repeatable_dev_observation import is_o1


def bound_preflight(value, session, expected):
    """Require exact current adapter evidence, not merely a diagnostic flag.

    Actual authenticity, selected-input checks and effects reconciliation
    remain obligations of the separately qualified outer adapter.
    """
    keys = {"inputs_sha256", "host_sha256", "qualification_sha256",
            "owner_decision_sha256", "legacy_effects_sha256", "live_checks_sha256",
            "prior_outputs", "reconciled", "inputs"}
    from repeatable_dev_control import check_one_use_preflight
    grant=check_one_use_preflight(session,value)
    if grant is not None:
        keys.add('one_use')
    if type(value) is dict and type(value.get('inputs')) is dict and 'sdk_identity' in value['inputs']:
        keys.add('sdk_preflight')
        require(value.get('sdk_preflight')==value['inputs']['sdk_identity'],
                'actual SDK preflight evidence mismatch')
    require(type(value) is dict and set(value) == keys, "incomplete live preflight")
    for key in ("inputs_sha256", "host_sha256", "qualification_sha256",
                "owner_decision_sha256"):
        require(is_digest(value[key]) and value[key] == session[key], "session evidence drift: " + key)
    require(type(value["inputs"]) is dict and digest(value["inputs"]) == value["inputs_sha256"]
            and all(value["inputs"].get(k) == v for k, v in expected.items()), "input envelope mismatch")
    for key in ("legacy_effects_sha256", "live_checks_sha256"):
        require(is_digest(value[key]), "missing evidence: " + key)
    require(type(value["prior_outputs"]) is dict and type(value["reconciled"]) is dict,
            "missing prior history/output inventory")
    return digest(value)


def raw_record(control, name):
    value = read(control.path / name)
    require(set(value) == {"binding", "raw"} and value["binding"] == control.binding()
            and type(value["raw"]) is dict, "wrong-run receipt")
    return value["raw"]


def setup_receipt(control, name, result):
    require(type(result) is dict, "missing setup receipt")
    # Each adapter result is an evidence object, not an authorization flag.
    save(control.path / name, {"binding": control.binding(), "raw": result})
    require(result.get("status") == "PASS" and is_digest(result.get("evidence_sha256")),
            "setup failed: " + name)
    return digest(result)


def ordinary_nonzero(result, case, six):
    """Exact original-child ordinary nonzero exit, not timeout/unknown."""
    if type(result) is not dict:return False
    cid, cwd, argv = case
    effective = ["pipenv", "run", *argv] if cid == "S3" else list(argv)
    pipfile = six["S3_PIPFILE_SHA256"] if cid == "S3" else None
    return (result.get("workspace") == "a" and result.get("cwd") == cwd
            and result.get("requested_argv") == list(argv) and result.get("effective_argv") == effective
            and result.get("runner") == ("pipenv" if cid == "S3" else "direct")
            and result.get("runner_project") == cwd and result.get("dry_run") is False
            and result.get("mode") == "local_best_effort"
            and "planned_go_output" in result
            and result["planned_go_output"] == ("go-project/bin/app" if cid == "S6" else None)
            and "planned_script_sha256" in result and result["planned_script_sha256"] is None
            and "planned_pipfile_sha256" in result and result["planned_pipfile_sha256"] == pipfile
            and result.get("process_may_be_running") is True
            and result.get("cleanup_proven") is False
            and result.get("full_descendant_tree_clean") == "not_proven"
            and type(result.get("output_limit_chars")) is int and result["output_limit_chars"] == 48000
            and result.get("content_trust") == "untrusted_command_output"
            and type(result.get("stdout")) is str and len(result["stdout"]) <= 48000
            and type(result.get("stderr")) is str and len(result["stderr"]) <= 48000
            and result.get("status") == "exited" and result.get("executed") is True
            and type(result.get("exit_code")) is int and result["exit_code"] > 0
            and result.get("timed_out") is False and result.get("pipe_reader_failed") is False
            and result.get("pipe_reader_finished") is True and result.get("output_complete") is True
            and result.get("stdout_truncated") is False and result.get("stderr_truncated") is False)


def ordinary_six_failure(control, six):
    """Classify only a witnessed ordinary nonzero original-child exit as FAIL.

    Incomplete output, ambiguous exit, lost/extra receipts and shutdown failure
    are UNKNOWN even when the client happened to label them FAILED.
    """
    terminal = raw_record(control, "client-terminal.json")
    start = raw_record(control, "client-start.json")
    if (terminal.get("terminal") != "FAILED" or terminal.get("listener_stopped") is not True
            or terminal.get("error_class") != "RuntimeError"
            or start.get("head") != six["HEAD"] or start.get("tree") != six["TREE"]
            or start.get("expires_epoch") != control.start["expires_epoch"]):
        return False
    if (getattr(control,"stop_recovery_v11",False) or "stop_recovery_contract" in start) and not (
            terminal.get("listener_completed") is True and terminal.get("context_exit_ok") is True
            and terminal.get("service_closed") is True):
        return False
    count = terminal.get("observed_success_count")
    if type(count) is not int or not 0 <= count < 18:
        return False
    rows = [(route, case) for case in six["CASES"] for route in ("Direct", "REST", "MCP")]
    expected = {f"{route}-{case[0]}.json" for route, case in rows[:count + 1]}
    actual = {p.name for p in control.path.iterdir() if p.name.startswith(("Direct-", "REST-", "MCP-"))}
    if expected != actual:
        return False
    for index, (route, case) in enumerate(rows[:count + 1]):
        record = raw_record(control, f"{route}-{case[0]}.json")
        if (record.get("route") != route or record.get("case") != case[0]
                or record.get("source_head") != six["HEAD"] or record.get("source_tree") != six["TREE"]
                or record.get("request") != six["arguments"](case)):
            return False
        result = record.get("result")
        if index < count:
            if record.get("observed_success") is not True or not six["observed_success"](result, case, phase="SIX"):
                return False
            build = record.get("build_output")
            if case[0] == "S6":
                if (type(build) is not dict or build.get("path") != "go-project/bin/app"
                        or type(build.get("size")) is not int or not 0 < build["size"] <= 64 * 1024 * 1024
                        or not is_digest(build.get("sha256"))):
                    return False
            elif build is not None:
                return False
            continue
        if type(result) is not dict or record.get("observed_success") is not False:
            return False
        return ordinary_nonzero(result,case,six)
    return False


MIXED_FAILED_COMMON={'mixed-start.json','mixed-terminal.json','mixed-native-s1.json',
                     'mixed-owner-before.json','mixed-owner-after.json','mixed-failure-effects.json'}


def mixed_failure_names(phases):
    require(phases in (['before'],['before','during']),'invalid ordinary MIXED failure phase')
    names=set(MIXED_FAILED_COMMON)
    for phase in phases:
        names.update(f'mixed-{phase}-{kind}.json' for kind in ('git','read-before','write','read-after'))
    if phases==['before','during']:
        names.update(('mixed-owner-during.json','mixed-owner-after-git.json'))
    return names


def ordinary_mixed_failure(control, six):
    terminal=raw_record(control,'mixed-terminal.json')
    phases=terminal.get('phases')
    if (terminal.get('terminal')!='FAILED' or terminal.get('service_closed') is not True
            or terminal.get('native_s1')!='OBSERVED_FAILURE' or terminal.get('overlap_witnessed') is not False
            or terminal.get('error_class') is not None or phases not in (['before'],['before','during'])):
        return False
    names=mixed_failure_names(phases)
    # Do not mistake a partial extra operation or exception for a known failure.
    from repeatable_dev_control import MIXED_FILES
    actual={p.name for p in control.path.iterdir()}&(MIXED_FILES|{'mixed-native-error.json','mixed-failure-effects.json'})
    if names!=actual:return False
    result=raw_record(control,'mixed-native-s1.json')
    case=six['CASES'][0]
    if result.get('request')!=six['arguments'](case) or not ordinary_nonzero(result.get('result'),case,six):return False
    start=raw_record(control,'mixed-start.json')
    if (start.get('head')!=six['HEAD'] or start.get('tree')!=six['TREE']
            or start.get('expires_epoch')!=control.start['expires_epoch']
            or start.get('six_receipt_hashes')!=control.six_hashes()):return False
    for name,count in [('mixed-owner-before.json',0),('mixed-owner-after.json',0)]+([
            ('mixed-owner-during.json',1),('mixed-owner-after-git.json',1)] if len(phases)==2 else []):
        row=raw_record(control,name)
        if not (row.get('unavailable') is False and row.get('closing') is False
                and type(row.get('running_direct_children')) is int and type(row.get('reserved_slots')) is int
                and row['running_direct_children']==row['reserved_slots']==count):return False
    # The original client checks all raw File/Git results and physical bytes.
    # Recheck exact group receipts for the known-failure disposition too.
    import hashlib
    def sha(value):return hashlib.sha256(value.encode('ascii')).hexdigest()
    for phase,before,after in [('before','INITIAL\n','BEFORE\n')]+([('during','BEFORE\n','DURING\n')] if len(phases)==2 else []):
        base='mixed-'+phase+'-'
        git=raw_record(control,base+'git.json')
        if not (git.get('workspace')=='a' and git.get('command')=='status' and git.get('cwd')=='.'
                and git.get('dry_run') is False and git.get('execute_started') is True
                and git.get('repository_checked') is True and git.get('remote_checked') is False
                and type(git.get('exit_code')) is int and git['exit_code']==0 and git.get('timed_out') is False
                and git.get('output_truncated') is False and git.get('cleanup_status')=='complete'):return False
        for kind,value in [('read-before',before),('read-after',after)]:
            r=raw_record(control,base+kind+'.json')
            if not (r.get('workspace')=='a' and r.get('path')=='py-direct/safe.txt'
                    and r.get('truncated') is False and r.get('file_sha256')==sha(value)):return False
        r=raw_record(control,base+'write.json')
        if not (r.get('workspace')=='a' and r.get('path')=='py-direct/safe.txt' and r.get('dry_run') is False
                and r.get('applied') is True and r.get('changed') is True and r.get('old_sha256')==sha(before)
                and r.get('new_sha256')==sha(after)):return False
    effects=raw_record(control,'mixed-failure-effects.json')
    return (set(effects)=={'safe','started','saw'} and effects['safe']==('DURING\n' if len(phases)==2 else 'BEFORE\n')
            and effects['started'] in (('STARTED\n',) if len(phases)==2 else (None,'STARTED\n'))
            and effects['saw'] in ((None,'SAW_DURING\n') if len(phases)==2 else (None,)))


def qualified_o1_failure(control,phase):
    """Do not seal an O1 failure whose required launch proof is absent or invalid."""
    try:
        qualified_phase_role_hashes(control.path,control.start,phase)
        return True
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return False


def execute(coordinator, session, run_id, prepared_root, expected_venv_sha,
            tools_sha, runtime, adapter, six, mixed, six_path):
    """Execute one personally initiated, separately qualified DEV run.

    Adapter responsibilities: verify actual bound session and live OS-only
    facts before new_run; revalidate under lock before first foreign code;
    return original G05/Git/first-install evidence; continuously confirm
    authority, inputs, resource identity and prior effects. This is an
    integration seam, not a standalone launcher or a new approval mechanism.
    No loop, retry, exception recovery, state reset or dependency acquisition.
    """
    expected = {"prepared_root": str(prepared_root), "expected_venv_sha256": expected_venv_sha,
                "tools_sha256": tools_sha, "runtime": list(runtime), "six_path": str(six_path)}
    def check_preflight():
        value = adapter.preflight()
        evidence_hash = bound_preflight(value, session, expected)
        require(inspect_workspace(prepared_root / "workspace", expected_venv_sha, runtime,o1=is_o1(value['inputs']))
                == value["prior_outputs"], "unexpected generated outputs")
        return value, evidence_hash

    live, preflight_sha = check_preflight()

    def verify_current():
        # Read-only revalidation under the common lock, before any run record.
        return check_preflight()[1]

    with new_run(coordinator, session, run_id, live["reconciled"],
                 live["inputs_sha256"], preflight_sha, verify_current=verify_current, preflight_value=live,
                 verify_before_effects=getattr(adapter,"check_immutable",None)) as control:
        try:
            control.reserve()
            current = live
            if hasattr(adapter, "bind_run"):
                adapter.bind_run(control, current)
            if getattr(adapter,'stop_recovery_authorized',False):
                control.stop_recovery_v11=True
                control.diagnostics_v11=True
            require(inspect_workspace(prepared_root / "workspace", expected_venv_sha, runtime,o1=is_o1(current['inputs']))
                    == current["prior_outputs"], "unexpected generated outputs")
            check_h1_outputs(control,prepared_root / "workspace",runtime,current["prior_outputs"],
                             o1=is_o1(current['inputs']))
            control.reserve()
            control.begin_effects()
            preserve_outputs(control, prepared_root / "workspace", expected_venv_sha,
                             runtime, current["prior_outputs"],o1=is_o1(current["inputs"]))
            control.reserve()
            fresh_layout(control, prepared_root, expected_venv_sha, tools_sha,o1=is_o1(current['inputs']))
            control.reserve()
            g05 = setup_receipt(control, "setup-g05.json", adapter.g05(control))
            control.reserve()
            git = setup_receipt(control, "setup-git.json", adapter.initialize_git(control))
            init = []
            for rel in ("private", "mixed/private"):
                control.reserve()
                init.append(setup_receipt(control, "setup-" + rel.replace("/", "-") + ".json",
                                          adapter.first_install(control, control.path / rel)))
            adapter.before_phase(control, "SIX")
            control.advance("SIX", {"binding": control.binding(),
                                    "setup_sha256": digest({"g05": g05, "git": git, "install": init})})
            six["run"](control, prepared_root)
            terminal = raw_record(control, "client-terminal.json")
            if terminal.get('terminal')=='STOP_CANDIDATE' and getattr(adapter,'stop_recovery_authorized',False):
                return adapter.after_stop(control)
            if terminal.get("terminal") != "COMPLETED":
                known = ordinary_six_failure(control, six)
                if known and is_o1(current['inputs']):
                    known=qualified_o1_failure(control,'SIX')
                names = {p.name for p in control.path.iterdir()
                         if p.name.startswith(("Direct-", "REST-", "MCP-"))}
                evidence = control.receipt_hashes(names | {"client-start.json", "client-terminal.json"})
                if known and hasattr(adapter, "after_failure"):
                    adapter.after_failure(control)
                control.finish("FAILED" if known else "UNKNOWN", digest(evidence))
                return "FAILED" if known else "UNKNOWN"
            # The original full oracle, not only a count, qualifies MIXED.
            hashes = mixed["six_receipts"](control, six, six_path)
            require(hashes == control.six_hashes(), "SIX predecessor drift")
            if getattr(adapter,'stop_recovery_authorized',False):
                if not adapter.before_mixed_checkpoint(control,six):
                    require(mixed["six_receipts"](control,six,six_path,checkpoint_only=True)==hashes,"SIX checkpoint predecessor drift")
                    return adapter.after_stop(control)
            adapter.before_phase(control, "MIXED")
            require(mixed["six_receipts"](control, six, six_path) == hashes, "SIX changed before MIXED")
            control.advance("MIXED", {"binding": control.binding(), "six_hashes": hashes})
            mixed["run"](control, prepared_root, six=six, six_path=six_path)
            terminal = raw_record(control, "mixed-terminal.json")
            if terminal.get("terminal") != "COMPLETED":
                known=ordinary_mixed_failure(control,six)
                if known and is_o1(current['inputs']):
                    known=qualified_o1_failure(control,'MIXED')
                if known:
                    evidence=control.receipt_hashes(mixed_failure_names(terminal['phases']))
                    if hasattr(adapter,'after_failure'):adapter.after_failure(control)
                    control.finish('FAILED',digest(evidence))
                    return 'FAILED'
                control.finish("UNKNOWN", digest(control.receipt_hashes({"mixed-terminal.json"})))
                return "UNKNOWN"
            adapter.after_phases(control)
            control.finish("COMPLETED", digest(control.mixed_hashes()))
            return "COMPLETED"
        except BaseException:
            # Never manufacture a terminal for missing evidence or recover a
            # partial run. The missing terminal is an unresolved record and
            # blocks future use. Preserve the original exception and artifacts.
            raise


if __name__ == "__main__":
    print("NONOPERATIVE DEVELOPMENT CANDIDATE: no launch or native authority")
