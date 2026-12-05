"""Selected Python venv context, SAFE T0: inert files; no tool processes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from gateway.lbe_mvp_tools import MvpTrustedTools
from gateway.lbe_worker import LbeNoChildStarted, LbeWorkPlan
from gateway.private_fs import PrivateFileError


def _binary(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x7fELF inert test bytes, never executed")
    path.chmod(0o775)
    return path


def _venv(path: Path, base: Path, *, copied: bool = False) -> Path:
    bin_dir = path / "bin"
    bin_dir.mkdir(parents=True)
    python = bin_dir / "python"
    if copied:
        _binary(python)
    else:
        (bin_dir / "python3.14").symlink_to(base)
        python.symlink_to("python3.14")
    (path / "pyvenv.cfg").write_text(
        f"home = {base.parent}\ninclude-system-site-packages = false\n")
    return python


@pytest.fixture
def tools(tmp_path, monkeypatch):
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: pytest.fail("T0 must never spawn"))
    root = tmp_path.resolve()
    workspace = root / "workspace"
    workspace.mkdir()
    base = _binary(root / "base" / "bin" / "python3.14")
    python = _venv(root / "venv", base)
    go = _binary(root / "tools" / "go")
    pipenv = root / "tools" / "pipenv"
    pipenv.write_text(f"#!{base}\n# inert console script\n")
    pipenv.chmod(0o775)
    pip_project = workspace / "py-pipenv"
    _binary(pip_project / ".venv" / "bin" / "python")
    (pip_project / "Pipfile").write_text("[packages]\n")
    private = root / "private"
    private.mkdir(mode=0o700)

    def load(selected=python):
        config = private / "mvp-exec-tools.json"
        config.write_text(json.dumps({"executables": {
            "python": str(selected), "pipenv": str(pipenv), "go": str(go)}}))
        config.chmod(0o600)
        return MvpTrustedTools.load(private, workspace_roots=(str(workspace),))

    return load, root, workspace, base, python, pipenv, go


def _launch(selected, workspace, argv=("python", "-m", "pytest", "-q"),
            *, runner="direct", cwd="py-direct"):
    effective = ("pipenv", "run", *argv) if runner == "pipenv" else argv
    plan = LbeWorkPlan("a", cwd, argv, effective, runner, cwd, 120)
    return selected.select_launch(plan, workspace_root=workspace)


@pytest.mark.parametrize("argv", [
    ("python", "-m", "pytest", "-q"),
    ("python", "-m", "compileall", "-q", "./src"),
])
def test_selected_symlink_venv_keeps_python_invocation(tools, monkeypatch, argv):
    load, _, workspace, base, python, _, _ = tools
    monkeypatch.setenv("PYTHONPATH", "/untrusted")
    monkeypatch.setenv("VIRTUAL_ENV", "/untrusted")
    monkeypatch.setenv("PYTHONHOME", "/untrusted")
    actual, env = _launch(load(), workspace, argv)
    assert actual == [str(python), *argv[1:]]
    assert actual[0] != str(base)
    assert env["PATH"].split(os.pathsep)[0] == str(python.parent)
    assert not {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"} & env.keys()


def test_copied_venv_and_ordinary_alias_remain_usable(tools):
    load, root, workspace, base, _, _, _ = tools
    copied = _venv(root / "copied", base, copied=True)
    assert _launch(load(copied), workspace)[0][0] == str(copied)
    alias = root / "tools" / "python"
    alias.symlink_to(base)
    argv, env = _launch(load(alias), workspace)
    assert argv[0] == str(base)
    assert env["PATH"].split(os.pathsep)[0] == str(base.parent)


@pytest.mark.parametrize("mutation", ["remove", "rewrite", "replace", "add-bin-config",
                                       "retarget", "same-target-link", "home-drift"])
def test_venv_drift_refuses_before_launch(tools, mutation):
    load, root, workspace, base, python, _, _ = tools
    selected = load()
    cfg = python.parent.parent / "pyvenv.cfg"
    if mutation == "remove":
        cfg.unlink()
    elif mutation == "rewrite":
        before = cfg.stat()
        cfg.write_text(cfg.read_text().replace("false", "true "))
        os.utime(cfg, ns=(before.st_atime_ns, before.st_mtime_ns))
    elif mutation == "replace":
        replacement = cfg.with_suffix(".new")
        replacement.write_bytes(cfg.read_bytes())
        replacement.replace(cfg)
    elif mutation == "add-bin-config":
        (python.parent / "pyvenv.cfg").write_bytes(cfg.read_bytes())
    elif mutation == "retarget":
        other = _binary(root / "other" / "python")
        python.unlink()
        python.symlink_to(other)
    elif mutation == "same-target-link":
        python.unlink()
        python.symlink_to(base)
    else:
        base.parent.rename(base.parent.with_name("old-bin"))
        _binary(base)
    with pytest.raises(LbeNoChildStarted):
        _launch(selected, workspace)


def test_new_venv_config_for_previously_ordinary_alias_refused(tools):
    load, root, workspace, base, _, _, _ = tools
    alias = root / "tools" / "python"
    alias.symlink_to(base)
    selected = load(alias)
    (alias.parent / "pyvenv.cfg").write_text(f"home = {base.parent}\n")
    with pytest.raises(LbeNoChildStarted):
        _launch(selected, workspace)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory", "fifo",
                                   "oversized", "duplicate-home", "relative-home"])
def test_invalid_venv_config_is_rejected_at_startup(tools, kind):
    load, root, _, base, python, _, _ = tools
    cfg = python.parent.parent / "pyvenv.cfg"
    data = cfg.read_bytes()
    cfg.unlink()
    other = root / "other.cfg"
    other.write_bytes(data)
    if kind == "symlink":
        cfg.symlink_to(other)
    elif kind == "hardlink":
        os.link(other, cfg)
    elif kind == "directory":
        cfg.mkdir()
    elif kind == "fifo":
        os.mkfifo(cfg)
    elif kind == "oversized":
        cfg.write_bytes(data + b"x" * 65536)
    elif kind == "duplicate-home":
        cfg.write_bytes(data + f"home = {base.parent}\n".encode())
    else:
        cfg.write_text("home = relative/bin\n")
    with pytest.raises(PrivateFileError):
        load()


@pytest.mark.parametrize("kind", ["inside", "parent-alias", "intermediate-link",
                                   "home-link", "workspace-inside-venv"])
def test_venv_must_not_depend_on_workspace_selectors(tools, kind):
    load, root, workspace, base, python, _, _ = tools
    if kind == "inside" or kind == "parent-alias":
        python = _venv(workspace / "nested-venv", base)
        if kind == "parent-alias":
            alias = root / "outside-alias"
            alias.symlink_to(python.parent, target_is_directory=True)
            python = alias / "python"
    elif kind == "intermediate-link":
        alias = workspace / "python-hop"
        alias.symlink_to(base)
        python.unlink()
        python.symlink_to(alias)
    elif kind == "home-link":
        alias = workspace / "home-hop"
        alias.symlink_to(base.parent, target_is_directory=True)
        (python.parent.parent / "pyvenv.cfg").write_text(f"home = {alias}\n")
    else:
        python = _venv(root / "containing-venv", base)
        (python.parent.parent / "workspace").mkdir()
        # Load with the nested Workspace explicitly (not a missing-root failure).
        config = root / "private" / "mvp-exec-tools.json"
        load(python)
        with pytest.raises(PrivateFileError):
            MvpTrustedTools.load(config.parent, workspace_roots=(
                str(python.parent.parent / "workspace"),))
        return
    with pytest.raises(PrivateFileError):
        load(python)


@pytest.mark.parametrize("argv", [("go", "test", "./..."), ("go", "vet", "./..."),
                                  ("go", "build", "-o", "bin/app", "./cmd/app")])
def test_go_retains_original_physical_tool_and_env(tools, monkeypatch, argv):
    load, _, workspace, base, _, _, go = tools
    monkeypatch.setenv("GOFLAGS", "-toolexec=/untrusted")
    monkeypatch.setenv("GOCACHEPROG", "/untrusted")
    actual, env = _launch(load(), workspace, argv, cwd="go-project")
    assert actual == [str(go), *argv[1:]]
    assert env["PATH"].split(os.pathsep)[0] == str(base.parent)
    assert env["GOFLAGS"] == "" and env["GOENV"] == "off"
    assert env["GOTOOLCHAIN"] == "local" and env["CGO_ENABLED"] == "0"
    assert "GOCACHEPROG" not in env


def test_pipenv_retains_project_interpreter_and_old_path(tools, monkeypatch):
    load, _, workspace, base, _, pipenv, _ = tools
    monkeypatch.setenv("PIPENV_PYTHON", "/untrusted")
    actual, env = _launch(load(), workspace, runner="pipenv", cwd="py-pipenv")
    assert actual == [str(pipenv), "run", "python", "-m", "pytest", "-q"]
    assert env["PATH"].split(os.pathsep)[0] == str(base.parent)
    assert env["PIPENV_PYTHON"] == str(workspace / "py-pipenv/.venv/bin/python")
    assert env["PIPENV_PIPFILE"] == str(workspace / "py-pipenv/Pipfile")
    assert env["PIPENV_IGNORE_VIRTUALENVS"] == "1"


@pytest.mark.parametrize("kind", ["inside", "intermediate-link", "nested-workspace"])
def test_physical_workspace_identity_denies_venv_even_without_text_overlap(
        tools, monkeypatch, kind):
    """Model a textual alias miss; actual directory identities remain real."""
    load, root, workspace, base, python, _, _ = tools
    if kind == "inside":
        python = _venv(workspace / "inside", base)
    elif kind == "intermediate-link":
        hop = workspace / "python-hop"
        hop.symlink_to(base)
        python.unlink()
        python.symlink_to(hop)
    else:
        python = _venv(root / "container", base)
        nested = python.parent.parent / "nested"
        nested.mkdir()
        load(python)
    monkeypatch.setattr(Path, "is_relative_to", lambda *args: False)
    with pytest.raises(PrivateFileError):
        if kind == "nested-workspace":
            MvpTrustedTools.load(root / "private", workspace_roots=(str(nested),))
        else:
            load(python)


@pytest.mark.parametrize("target", ["base", "other-venv", "bad-home", "workspace"])
def test_original_venv_config_cannot_be_erased_by_bin_alias(tools, target):
    """B: original A context must not silently become base or another venv."""
    load, root, workspace, base, python, _, _ = tools
    original = (workspace if target == "workspace" else root) / "selected-a"
    original.mkdir()
    destination = base.parent if target == "base" else python.parent
    (original / "bin").symlink_to(destination, target_is_directory=True)
    home = root / "missing-home" if target == "bad-home" else base.parent
    (original / "pyvenv.cfg").write_text(f"home = {home}\n")
    if target == "workspace":
        alias = root / "selected-alias"
        alias.symlink_to(original, target_is_directory=True)
        original = alias
    name = base.name if target == "base" else python.name
    with pytest.raises(PrivateFileError):
        load(original / "bin" / name)


@pytest.mark.parametrize("physical_only", [False, True])
def test_original_invocation_chain_cannot_traverse_workspace(tools, monkeypatch,
                                                             physical_only):
    """C: an outside alias can hide a Workspace-controlled parent hop."""
    load, root, workspace, base, python, _, _ = tools
    other = _venv(root / "alternate", base)
    hop = workspace / "bin-hop"
    hop.symlink_to(python.parent, target_is_directory=True)
    alias = root / "operator-bin"
    alias.symlink_to(hop, target_is_directory=True)
    if physical_only:
        monkeypatch.setattr(Path, "is_relative_to", lambda *args: False)
    for target in (python, other):
        hop.unlink()
        hop.symlink_to(target.parent, target_is_directory=True)
        with pytest.raises(PrivateFileError):
            load(alias / "python")


def test_equivalent_trusted_venv_alias_and_context_drift(tools):
    load, root, workspace, base, python, _, _ = tools
    alias = root / "trusted-venv"
    alias.symlink_to(python.parent.parent, target_is_directory=True)
    selected = load(alias / "bin" / "python")
    assert _launch(selected, workspace)[0][0] == str(python)
    alias.unlink()
    alias.symlink_to(python.parent.parent, target_is_directory=True)
    with pytest.raises(LbeNoChildStarted):
        _launch(selected, workspace)


def test_trusted_bin_alias_with_no_competing_config_pins_absence(tools):
    load, root, workspace, base, python, _, _ = tools
    outside = root / "outside"
    outside.mkdir()
    (outside / "bin").symlink_to(python.parent, target_is_directory=True)
    selected = load(outside / "bin" / "python")
    assert _launch(selected, workspace)[0][0] == str(python)
    (outside / "pyvenv.cfg").write_bytes((python.parent.parent / "pyvenv.cfg").read_bytes())
    with pytest.raises(LbeNoChildStarted):
        _launch(selected, workspace)
    # Identical contents in a different configuration location are not the
    # same invocation context; a fresh service must refuse them too.
    with pytest.raises(PrivateFileError):
        load(outside / "bin" / "python")


def test_trusted_original_directory_hop_retarget_refuses(tools):
    load, root, workspace, base, python, _, _ = tools
    other = _venv(root / "alternate", base)
    hop = root / "trusted-hop"
    hop.symlink_to(python.parent, target_is_directory=True)
    alias = root / "operator-bin"
    alias.symlink_to(hop, target_is_directory=True)
    selected = load(alias / "python")
    assert _launch(selected, workspace)[0][0] == str(python)
    hop.unlink()
    hop.symlink_to(other.parent, target_is_directory=True)
    with pytest.raises(LbeNoChildStarted):
        _launch(selected, workspace)
    assert _launch(load(alias / "python"), workspace)[0][0] == str(other)
