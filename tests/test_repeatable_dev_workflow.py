"""Offline integrated T0; real control/fixture code, fake adapter and clients.

Synthetic fixture pins and fake receipt oracle are deliberate test substitutes.
No Mac, native child, Git, listener, dependency install or actual product import.
"""
import copy
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_fixtures as f
import repeatable_dev_workflow as w


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rev15-t0-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.coord = self.root / "coordinator"
        self.prepared = self.root / "prepared"
        for p in (self.coord, self.coord / "runs", self.prepared):
            p.mkdir(mode=0o700)
        f.write_new(self.coord / "owner.lock", b"")
        f.write_new(self.coord / c.JOURNAL, b"")
        for rel in ("workspace", "workspace/py-direct", "workspace/py-direct/src",
                    "workspace/py-pipenv", "workspace/py-pipenv/.venv",
                    "workspace/go-project", "workspace/go-project/cmd",
                    "workspace/go-project/cmd/app", "workspace/go-project/bin",
                    "private", "mixed", "mixed/workspace", "mixed/workspace/py-direct"):
            (self.prepared / rel).mkdir(mode=0o700)
        fixed = {name: (name + " synthetic\n").encode() for name in f.FIXED}
        self.stack = patch.multiple(f, FIXED={name: sha(raw) for name, raw in fixed.items()},
                                    OVERLAP=sha(b"synthetic overlap\n"))
        self.stack.start()
        self.addCleanup(self.stack.stop)
        for name, raw in fixed.items():
            f.write_new(self.prepared / "workspace" / name, raw)
        f.write_new(self.prepared / "workspace/py-direct/expected-venv.json", b"{}\n")
        f.write_new(self.prepared / "private/mvp-exec-tools.json", b"{}\n")
        f.write_new(self.prepared / "mixed/workspace/py-direct/test_native_overlap.py", b"synthetic overlap\n")
        self.sentinel = self.prepared / "workspace/py-pipenv/.venv/keep"
        f.write_new(self.sentinel, b"untouched\n")
        self.venv_id = self.sentinel.stat().st_ino
        self.tools_sha = sha(b"{}\n")
        self.venv_sha = sha(b"{}\n")
        self.runtime = ("cpython-313", "cpython-314", "9.1.1", "9.1.1")
        self.six_path = self.prepared / "six.py"
        f.write_new(self.six_path, b"synthetic client\n")
        self.inputs = {"prepared_root": str(self.prepared), "expected_venv_sha256": self.venv_sha,
                       "tools_sha256": self.tools_sha, "runtime": list(self.runtime),
                       "six_path": str(self.six_path)}
        self.session = dict(design=c.DESIGN, head=c.HEAD, tree=c.TREE, uid=os.geteuid(),
                            host_sha256="1" * 64, coordinator=str(self.coord),
                            coordinator_identity=c.domain_identity(self.coord),
                            inputs_sha256=c.digest(self.inputs), qualification_sha256="2" * 64,
                            owner_decision_sha256="3" * 64, expires_epoch=int(time.time()) + 3600,
                            risk_accepted=True)
        self.live = {key: self.session[key] for key in ("inputs_sha256", "host_sha256", "qualification_sha256", "owner_decision_sha256")}
        self.live.update(inputs=self.inputs, legacy_effects_sha256="4" * 64, live_checks_sha256="5" * 64,
                         prior_outputs={}, reconciled={})
        self.events = []
        self.preflights = 0
        self.drift = False
        self.setup_failure = None
        self.six_failure = None
        self.bad_predecessor = False
        self.bad_mixed = False
        self.stop_before_mixed = False
        self.cases = (("S1", "py-direct", ("python", "-m", "pytest", "-q")),
                      ("S2", "py-direct", ("python", "-m", "compileall", "-q", "./src")),
                      ("S3", "py-pipenv", ("python", "-m", "pytest", "-q")),
                      ("S4", "go-project", ("go", "test", "./...")),
                      ("S5", "go-project", ("go", "vet", "./...")),
                      ("S6", "go-project", ("go", "build", "-o", "bin/app", "./cmd/app")))
        self.six = dict(HEAD=c.HEAD, TREE=c.TREE, CASES=self.cases, S3_PIPFILE_SHA256="6" * 64,
                        arguments=self.arguments, observed_success=self.observed, run=self.run_six)
        self.mixed = dict(six_receipts=self.predecessor, run=self.run_mixed)
        for target in ("subprocess.Popen", "socket.socket"):
            trap = patch(target, side_effect=AssertionError("foreign operation forbidden in T0"))
            trap.start()
            self.addCleanup(trap.stop)

    def preflight(self):
        self.preflights += 1
        self.events.append("preflight")
        value = copy.deepcopy(self.live)
        if self.drift and self.preflights == 2:
            value["live_checks_sha256"] = "9" * 64
        return value

    def setup(self, control, label):
        self.events.append(label)
        self.assertEqual(control.phase, "SETUP")
        with self.assertRaises(BlockingIOError):
            with c.coordinator_lock(self.coord):
                pass
        return {"status": "FAIL" if self.setup_failure == label else "PASS", "evidence_sha256": "7" * 64}

    def g05(self, control):
        return self.setup(control, "g05")

    def initialize_git(self, control):
        return self.setup(control, "git")

    def first_install(self, control, path):
        self.assertFalse((path / "exec-state").exists())
        self.assertEqual((path / "mvp-exec-tools.json").read_bytes(), b"{}\n")
        return self.setup(control, "init-" + str(path.relative_to(control.path)))

    def before_phase(self, control, phase):
        self.events.append("before-" + phase)
        if phase == "MIXED" and self.stop_before_mixed:
            raise ValueError("current eligibility changed")

    def after_phases(self, control):
        self.events.append("after")

    def arguments(self, case):
        return {"workspace": "a", "cwd": case[1], "argv": list(case[2]), "timeout_seconds": 120, "dry_run": False}

    def result(self, case):
        cid, cwd, argv = case
        return dict(workspace="a", cwd=cwd, requested_argv=list(argv),
                    effective_argv=["pipenv", "run", *argv] if cid == "S3" else list(argv),
                    runner="pipenv" if cid == "S3" else "direct", runner_project=cwd,
                    planned_go_output="go-project/bin/app" if cid == "S6" else None,
                    planned_script_sha256=None, planned_pipfile_sha256=self.six["S3_PIPFILE_SHA256"] if cid == "S3" else None,
                    process_may_be_running=True, dry_run=False, mode="local_best_effort", status="exited", executed=True,
                    exit_code=0, timed_out=False, pipe_reader_failed=False, pipe_reader_finished=True,
                    output_complete=True, stdout_truncated=False, stderr_truncated=False, cleanup_proven=False,
                    full_descendant_tree_clean="not_proven", output_limit_chars=48000,
                    content_trust="untrusted_command_output", stdout="2 passed in 0.1s", stderr="")

    def observed(self, result, case, *, phase):
        return result == self.result(case) and phase == "SIX"

    def run_six(self, control, prepared):
        self.events.append("six")
        self.assertEqual(prepared, self.prepared)
        self.assertEqual(control.phase, "SIX")
        control.record_six("client-start.json", dict(head=c.HEAD, tree=c.TREE, expires_epoch=control.start["expires_epoch"]))
        count = 0
        for case in self.cases:
            for route in ("Direct", "REST", "MCP"):
                result = self.result(case)
                if self.six_failure and count == 2:
                    result["exit_code"] = 1
                    if self.six_failure == "incomplete":
                        result["output_complete"] = False
                    if self.six_failure == "wrong-command":
                        result["requested_argv"] = ["wrong"]
                    if self.six_failure == "zero":
                        result["exit_code"] = 0
                        result["stdout"] = "1 skipped"
                    control.record_six(f"{route}-{case[0]}.json", dict(route=route, case=case[0],
                        source_head=c.HEAD, source_tree=c.TREE, request=self.arguments(case),
                        result=result, observed_success=False))
                    control.record_six("client-terminal.json", dict(terminal="FAILED", listener_stopped=True,
                        error_class="RuntimeError", observed_success_count=count))
                    return
                control.record_six(f"{route}-{case[0]}.json", dict(route=route, case=case[0],
                    source_head=c.HEAD, source_tree=c.TREE, request=self.arguments(case),
                    result=result, observed_success=True))
                count += 1
        control.record_six("client-terminal.json", dict(terminal="COMPLETED", observed_success_count=count, listener_stopped=True))

    def predecessor(self, control, six, six_path):
        self.events.append("verify-six")
        if self.bad_predecessor:
            raise ValueError("bad predecessor oracle")
        return control.six_hashes()

    def run_mixed(self, control, prepared, *, six, six_path):
        self.events.append("mixed")
        self.assertEqual(control.phase, "MIXED")
        self.assertEqual((control.path / "mixed/workspace/py-direct/safe.txt").read_bytes(), b"INITIAL\n")
        for name in c.MIXED_FILES - {"mixed-terminal.json"}:
            control.record_mixed(name, {"synthetic": True})
        control.record_mixed("mixed-terminal.json", dict(terminal="UNKNOWN" if self.bad_mixed else "COMPLETED",
            service_closed=True, overlap_witnessed=not self.bad_mixed, phases=["before", "during", "after"]))

    def execute(self, run_id="r1"):
        return w.execute(self.coord, self.session, run_id, self.prepared, self.venv_sha,
                         self.tools_sha, self.runtime, self, self.six, self.mixed, self.six_path)

    def reconcile(self, run_id):
        end = c.read(self.coord / "runs" / run_id / "terminal.json")
        self.live["reconciled"][run_id] = {"terminal_sha256": c.digest(end), "effects_sha256": "8" * 64}

    def test_repeat_success_with_fresh_layout_and_preserved_output(self):
        self.assertEqual(self.execute(), "COMPLETED")
        self.assertEqual(self.events, ["preflight", "preflight", "g05", "git", "init-private", "init-mixed/private",
                                        "before-SIX", "six", "verify-six", "before-MIXED", "verify-six", "mixed", "after"])
        self.reconcile("r1")
        output = self.prepared / "workspace/go-project/bin/app"
        f.write_new(output, b"synthetic previous output")
        self.live["prior_outputs"] = f.inspect_workspace(self.prepared / "workspace", self.venv_sha, self.runtime)
        self.assertEqual(self.execute("r2"), "COMPLETED")
        self.assertFalse(output.exists())
        self.assertEqual((self.coord / "runs/r2/prior-generated/go-project/bin/app").read_bytes(), b"synthetic previous output")
        self.assertEqual(self.sentinel.stat().st_ino, self.venv_id)
        self.assertEqual(self.sentinel.read_bytes(), b"untouched\n")
        self.assertNotEqual((self.coord / "runs/r1/private").stat().st_ino, (self.coord / "runs/r2/private").stat().st_ino)

    def test_preflight_drift_does_not_consume(self):
        self.drift = True
        with self.assertRaisesRegex(ValueError, "preflight changed"):
            self.execute()
        self.assertEqual(list((self.coord / "runs").iterdir()), [])
        self.assertEqual(self.events, ["preflight", "preflight"])
        self.drift = False
        self.assertEqual(self.execute(), "COMPLETED")

    def test_fixture_drift_does_not_consume(self):
        f.write_new(self.prepared / "workspace/unknown.txt", b"unknown")
        with self.assertRaises(ValueError):
            self.execute()
        self.assertEqual(list((self.coord / "runs").iterdir()), [])
        self.assertEqual(self.events, ["preflight"])

    def test_wrong_bound_input_no_consume(self):
        self.live["inputs"]["prepared_root"] = "/wrong"
        with self.assertRaises(ValueError):
            self.execute()
        self.assertFalse((self.coord / "runs/r1").exists())

    def test_setup_failure_stops(self):
        self.setup_failure = "git"
        with self.assertRaisesRegex(ValueError, "setup failed"):
            self.execute()
        self.assertEqual(self.events, ["preflight", "preflight", "g05", "git"])
        self.assertEqual(c.read(self.coord / "runs/r1/setup-git.json")["raw"]["status"], "FAIL")
        self.assertFalse((self.coord / "runs/r1/terminal.json").exists())
        with self.assertRaises(OSError):
            self.execute("r2")

    def test_ordinary_failure_then_distinct_run(self):
        self.six_failure = "ordinary"
        self.assertEqual(self.execute(), "FAILED")
        self.assertNotIn("mixed", self.events)
        self.reconcile("r1")
        self.six_failure = None
        self.assertEqual(self.execute("r2"), "COMPLETED")

    def test_unknown_after_incomplete_output(self):
        self.six_failure = "incomplete"
        self.assertEqual(self.execute(), "UNKNOWN")
        self.assertNotIn("mixed", self.events)
        self.reconcile("r1")
        with self.assertRaisesRegex(ValueError, "unknown historical run"):
            self.execute("r2")

    def test_wrong_result_vector_is_unknown(self):
        self.six_failure = "wrong-command"
        self.assertEqual(self.execute(), "UNKNOWN")
        self.assertNotIn("mixed", self.events)

    def test_exit_zero_without_expected_witness_is_unknown(self):
        self.six_failure = "zero"
        self.assertEqual(self.execute(), "UNKNOWN")
        self.assertNotIn("mixed", self.events)

    def test_bad_predecessor_never_enters_mixed(self):
        self.bad_predecessor = True
        with self.assertRaisesRegex(ValueError, "bad predecessor"):
            self.execute()
        self.assertNotIn("mixed", self.events)
        self.assertFalse((self.coord / "runs/r1/mixed-entry.json").exists())

    def test_phase_revalidation_failure_stops(self):
        self.stop_before_mixed = True
        with self.assertRaisesRegex(ValueError, "eligibility changed"):
            self.execute()
        self.assertNotIn("mixed", self.events)

    def test_mixed_unknown_never_completes(self):
        self.bad_mixed = True
        self.assertEqual(self.execute(), "UNKNOWN")
        self.assertNotIn("after", self.events)
        self.assertEqual(c.read(self.coord / "runs/r1/terminal.json")["terminal"], "UNKNOWN")

    def test_expiry_before_start_no_consume(self):
        self.session["expires_epoch"] = int(time.time()) + 20
        with self.assertRaisesRegex(ValueError, "expiry"):
            self.execute()
        self.assertFalse((self.coord / "runs/r1").exists())

    def test_lock_excludes_second_workflow(self):
        with c.coordinator_lock(self.coord):
            with self.assertRaises(BlockingIOError):
                self.execute()
        self.assertFalse((self.coord / "runs/r1").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
