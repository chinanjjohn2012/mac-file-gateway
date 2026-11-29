"""Keep the MS1 Legacy allowance separate from Multi's output contract.

These regressions use in-memory bytes, preview, and a fake child/selector.
No native command, OS pipe, or process signal is used.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from gateway.core import Gateway
from gateway.executor import _bounded_text
from gateway.lbe_output_capture import BoundedCapture
from gateway.lbe_plan import prepare_lbe_work_plan
from test_lbe_mvp_apply_t0 import mvp
from test_lbe_worker import FakeChild, FakeSelector, driver


@pytest.fixture(autouse=True)
def no_native(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("output-limit T0 must not start or signal a native process")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "kill", forbidden)
    monkeypatch.setattr(os, "killpg", forbidden, raising=False)


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_multi_redaction_expansion_has_a_separate_character_cap(stream):
    capture = BoundedCapture()
    # Exactly 48,000 raw bytes expand to 185,999 redacted characters.
    # The raw-byte cap alone cannot enforce the public character budget.
    capture.feed(stream, b"token=x\n" * 6000)
    capture.eof("stdout")
    capture.eof("stderr")

    result = capture.snapshot()
    assert capture.stored_bytes() == 48000
    assert len(result[stream]) == 48000
    assert result[stream].endswith("[...output truncated...]")
    assert "token=x" not in result[stream]
    assert result[stream + "_truncated"] is True
    assert result["output_complete"] is True
    other = "stderr" if stream == "stdout" else "stdout"
    assert result[other] == ""
    assert result[other + "_truncated"] is False


@pytest.mark.parametrize("size,truncated", [
    (47999, False), (48000, False), (48001, True),
])
def test_multi_raw_byte_boundary_preserves_plain_text(size, truncated):
    capture = BoundedCapture()
    capture.feed("stdout", b"x" * size)
    result = capture.snapshot()

    assert result["stdout"] == "x" * min(size, 48000)
    assert result["stdout_truncated"] is truncated
    assert capture.stored_bytes() == min(size, 48000)
    assert result["output_complete"] is False


def test_multi_preview_and_real_worker_result_share_the_output_budget(mvp):
    make, *_ = mvp
    service = make()
    child = FakeChild()
    selector = FakeSelector()

    def launch(_plan):
        selector.enqueue(91, b"visible output")
        selector.enqueue(91, b"")
        selector.enqueue(92, b"")
        child.exit.set()
        return child

    worker, owner, _ = driver(selector=selector, launch=launch)
    try:
        preview = service.invoke_exec(
            "a", "py-direct", ["python", "-m", "pytest", "-q"],
            dry_run=True)
        plan = prepare_lbe_work_plan(
            service.get("a"), cwd="py-direct",
            argv=["python", "-m", "pytest", "-q"], timeout_seconds=2)
        applied = worker.run(plan)

        assert applied["status"] == "exited"
        assert applied["stdout"] == "visible output"
        assert preview["output_limit_chars"] == applied["output_limit_chars"] == 48000
    finally:
        owner.close()
        service.close()


@pytest.mark.parametrize("size,truncated", [
    (48001, False), (1048576, False), (1048577, True),
])
def test_legacy_keeps_its_one_mib_output_allowance(tmp_path, size, truncated):
    root = tmp_path / "project"
    (root / "py-direct").mkdir(parents=True)
    gateway = Gateway(root, allow_exec=True, exec_paths=("py-direct",))
    try:
        preview = gateway.run_command(
            "py-direct", ["python", "-m", "pytest", "-q"], dry_run=True)
        text, was_truncated = _bounded_text(b"x" * size)

        assert preview["output_limit_chars"] == 1048576
        assert len(text) == min(size, 1048576)
        assert was_truncated is truncated
        if truncated:
            assert text.endswith("[...output truncated...]")
        else:
            assert text == "x" * size
    finally:
        gateway.close()
