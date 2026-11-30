"""SAFE T0 for the OS-only preparation candidate.

The temporary script replaces fixed probe paths and known installation
identities with synthetic files. It never runs candidate executables, Git,
package installers or product imports on a Mac.
"""
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

import pytest

from tools import local_mvp_acceptance as local

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/local_mvp_prepare.sh"
PRODUCT_MANIFEST = ROOT / "tools/local_mvp_product_source.sha256"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def put(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(mode)
    return path


@pytest.fixture
def prep(tmp_path):
    tmp_path = tmp_path.resolve()
    control = tmp_path / "control"
    parent = tmp_path / "private-parent"
    parent.mkdir(mode=0o700)
    probe = tmp_path / "probes"
    probe.mkdir(mode=0o700)
    launched = tmp_path / "forbidden-launch"
    homebrew = tmp_path / "homebrew"
    go = tmp_path / "go"
    framework = homebrew / "Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14"
    pipenv = homebrew / "Cellar/pipenv/2026.7.1/libexec"
    trap = "#!/bin/bash\nprintf unexpected > " + shlex.quote(str(launched)) + "\nexit 99\n"
    python = put(framework / "bin/python3.14", trap, 0o700)
    put(framework / "Python", "synthetic framework")
    put(framework / "lib/python3.14/example.py", "VALUE = 42\n")
    (homebrew / "bin").mkdir()
    (homebrew / "bin/python3").symlink_to(python)
    (pipenv / "bin").mkdir(parents=True)
    (pipenv / "bin/python").symlink_to(python)
    entry = put(pipenv / "bin/pipenv", "#!" + str(pipenv / "bin/python") + "\nraise SystemExit(99)\n", 0o700)
    (homebrew / "bin/pipenv").symlink_to(entry)
    put(pipenv / "lib/python3.14/site-packages/pipenv/__init__.py", "")
    go_bin = put(go / "bin/go", trap, 0o700)
    put(go / "VERSION", "go1.24.11\n")
    put(go / "src/example.go", "package example\n")
    for name in ("compile", "link", "asm"):
        put(go / "pkg/tool/darwin_arm64" / name, trap, 0o700)
    site = homebrew / "lib/python3.14/site-packages/pytest-9.0.0.dist-info"
    put(site / "METADATA", "Name: pytest\nVersion: 9.0.0\n")
    put(site / "RECORD", "synthetic\n")
    fake_git = put(probe / "git", trap, 0o700)

    source = put(control / "README.md", "synthetic product\n")
    executable = put(control / "tools/g05_ci_admission.py", "synthetic executable\n", 0o700)
    manifest = put(control / "tools/local_mvp_product_source.sha256",
                   digest(source) + "  ./README.md\n" +
                   digest(executable) + "  ./tools/g05_ci_admission.py\n")
    put(control / "MANIFEST.sha256", "synthetic control manifest\n")
    put(control / "ignored.txt", "not product input\n")

    fake_id = put(probe / "id", "#!/bin/bash\ncase \"$1\" in -u|-ru) printf '501\\n';; *) exit 99;; esac\n", 0o700)
    fake_uname = put(probe / "uname", "#!/bin/bash\ncase \"$1\" in -s) printf 'Darwin\\n';; -m) printf 'arm64\\n';; *) exit 99;; esac\n", 0o700)
    fake_sw_vers = put(probe / "sw_vers", "#!/bin/bash\ncase \"$1\" in -productVersion) printf '26.6.2\\n';; -buildVersion) printf '25G83\\n';; *) exit 99;; esac\n", 0o700)
    # Use the already running trusted T0 Python to adapt Darwin stat format,
    # not one of the synthetic candidate executables.
    fake_stat = put(probe / "stat", "#!" + sys.executable + "\n" + """
import os, stat, sys
s = os.stat(sys.argv[-1])
mode = format(stat.S_IMODE(s.st_mode), "o")
formats = {"%u:%Lp": f"501:{mode}", "%u:%g:%Lp:%z": f"501:80:{mode}:{s.st_size}"}
print(formats[sys.argv[2]])
""", 0o700)
    text = SCRIPT.read_text()
    replacements = {
        "/opt/homebrew": str(homebrew),
        "/usr/local/go": str(go),
        "/usr/bin/id": str(fake_id),
        "/usr/bin/uname": str(fake_uname),
        "/usr/bin/sw_vers": str(fake_sw_vers),
        "/usr/bin/stat": str(fake_stat),
        "/usr/bin/git": str(fake_git),
        "PRODUCT_COUNT=441": "PRODUCT_COUNT=2",
        "64455ca2d9bedfd42db4f47aa5ed0a4a63a5b3612fea6d3e4bad169617dc18cf": digest(manifest),
        "87d4df53fd91304be5bac391fb204643c36b7df2023c04a0953bcbc7d4fdf634": digest(python),
        "5e30c5f6fb6d3901b382443d8af985cd1aef7493e05874792cb36ae577c57780": digest(entry),
        "d2b119907caae4d24fa3f0c078b73cf6aafe966920f02da1380342feb44a8ac1": digest(go_bin),
    }
    for old, new in replacements.items():
        assert old in text
        text = text.replace(old, new)
    script = put(control / "tools/local_mvp_prepare.sh", text)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": str(parent)}

    def run(*args, extra_env=None):
        command = ["/bin/bash", "--noprofile", "--norc", str(script)]
        command += list(args) if args else ["--confirm-preparation-only", str(parent), "501"]
        result = subprocess.run(command, cwd=control, env={**env, **(extra_env or {})},
                                capture_output=True, text=True, timeout=30)
        assert not launched.exists(), "preparation launched a candidate tool"
        return result

    return dict(run=run, parent=parent, control=control, python=python, go=go,
                manifest=manifest, source=source, executable=executable)


def get_created(prep, result):
    roots = list(prep["parent"].iterdir())
    assert len(roots) == 1, (result.stdout, result.stderr)
    root = roots[0]
    assert "PREPARATION_ROOT=" + str(root) in result.stdout
    return root


def test_pinned_product_manifest_is_exact_current_shared_source():
    assert digest(PRODUCT_MANIFEST) == "64455ca2d9bedfd42db4f47aa5ed0a4a63a5b3612fea6d3e4bad169617dc18cf"
    lines = PRODUCT_MANIFEST.read_text().splitlines()
    assert len(lines) == 441
    names = set()
    for row in lines:
        expected, relative = row.split("  ./", 1)
        assert re.fullmatch(r"[0-9a-f]{64}", expected)
        assert relative not in names
        names.add(relative)
        path = ROOT / relative
        assert path.is_file() and not path.is_symlink()
        assert digest(path) == expected, relative
        assert bool(path.stat().st_mode & stat.S_IXUSR) == (relative == "tools/g05_ci_admission.py")
    assert "MANIFEST.sha256" not in names


def test_preparation_stages_exact_bytes_and_candidate_only(prep):
    result = prep["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    root = get_created(prep, result)
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    product = root / "product-source"
    assert {str(p.relative_to(product)) for p in product.rglob("*") if p.is_file()} == {
        "README.md", "tools/g05_ci_admission.py", "MANIFEST.sha256"}
    assert (product / "README.md").read_bytes() == prep["source"].read_bytes()
    assert (product / "MANIFEST.sha256").read_bytes() == prep["manifest"].read_bytes()
    assert stat.S_IMODE((product / "README.md").stat().st_mode) == 0o600
    assert stat.S_IMODE((product / "tools/g05_ci_admission.py").stat().st_mode) == 0o700
    for phase, expected in (("six", local.SIX_FIXTURE), ("mixed", local.MIXED_FIXTURE)):
        workspace = root / "fixtures" / phase / "workspace"
        actual = {p.relative_to(workspace).as_posix(): p.read_bytes()
                  for p in workspace.rglob("*") if p.is_file()}
        assert actual == {name: content.encode() for name, content in expected.items()}
        assert not (workspace / ".git").exists()
    assert (root / "fixtures/six/workspace/go-project/bin").is_dir()
    assert not (root / "fixtures/six/workspace/py-pipenv/.venv").exists()
    assert list((root / "events").iterdir()) == []
    lock = root / "evidence/inputs-candidate.tsv"
    data = lock.read_text()
    assert "PRODUCT_SOURCE_MODE\tMANIFEST_VERIFIED_STAGED_BYTES_NOT_GIT_CHECKOUT" in data
    assert "CONTROL_HEAD_AND_CLEAN_TREE\tNOT_ATTESTED" in data
    assert "GLOBAL_SITE_pytest_METADATA\t" in data
    assert "PIPENV_FIXTURE_PIPFILE_LOCK_VENV\tNOT_PREPARED" in data
    assert "MIXED_LOCAL_GIT\tNOT_PREPARED" in data
    assert "N1_L\tNOT_QUALIFIED" in data
    assert "FIRST_FOREIGN\tNOT_AUTHORIZED" in data
    assert "NATIVE\tNOT_RUN" in data
    assert "INPUT_CANDIDATE_SHA256=" + digest(lock) in result.stdout
    assert "STATUS=PREPARATION_CANDIDATE_CREATED_NOT_QUALIFIED" in result.stdout
    assert "FIXTURE_FILES=10" in result.stdout
    assert (root / "evidence/go_stdlib.sha256").is_file()
    assert (root / "evidence/pipenv_libexec.links").is_file()


@pytest.mark.parametrize("bad", ["--run", "--confirm-preparation-only"])
def test_no_consent_or_native_entry_refuses_before_write(prep, bad):
    result = prep["run"](bad)
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_CONSENT" in result.stderr
    assert list(prep["parent"].iterdir()) == []


def test_wrong_actual_uid_refuses_before_write(prep):
    result = prep["run"]("--confirm-preparation-only", str(prep["parent"]), "502")
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_IDENTITY" in result.stderr
    assert list(prep["parent"].iterdir()) == []


def test_parent_selector_refuses_without_disclosure(prep):
    result = prep["run"](extra_env={"PYTHONPATH": "SYNTHETIC_DO_NOT_PRINT"})
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_AMBIENT_ENV" in result.stderr
    assert "SYNTHETIC_DO_NOT_PRINT" not in result.stderr + result.stdout
    assert list(prep["parent"].iterdir()) == []


def test_nonprivate_parent_refuses(prep):
    prep["parent"].chmod(0o770)
    result = prep["run"]()
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_PARENT_WRITABLE" in result.stderr
    assert list(prep["parent"].iterdir()) == []


def test_pinned_manifest_drift_refuses_before_write(prep):
    prep["manifest"].write_text("drift\n")
    result = prep["run"]()
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_PRODUCT_MANIFEST" in result.stderr
    assert list(prep["parent"].iterdir()) == []


def test_tool_drift_refuses_before_write(prep):
    prep["python"].write_text("drift\n")
    result = prep["run"]()
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_TOOL_DRIFT" in result.stderr
    assert list(prep["parent"].iterdir()) == []


@pytest.mark.parametrize("kind,reason", [
    ("bytes", "PRODUCT_SOURCE_DRIFT"),
    ("link", "PRODUCT_SOURCE_PATH"),
    ("mode", "PRODUCT_MODE"),
])
def test_product_drift_never_qualifies_and_retains_partial_root(prep, kind, reason):
    if kind == "bytes":
        prep["source"].write_text("drift\n")
    elif kind == "link":
        outside = prep["control"].parent / "outside.txt"
        outside.write_bytes(prep["source"].read_bytes())
        prep["source"].unlink()
        prep["source"].symlink_to(outside)
    else:
        prep["executable"].chmod(0o600)
    result = prep["run"]()
    assert result.returncode == 78
    assert "BLOCKED_PREPARATION_" + reason in result.stderr
    assert "PREPARATION_CANDIDATE_CREATED_NOT_QUALIFIED" not in result.stdout
    root = get_created(prep, result)
    assert root.exists()
    assert list((root / "events").iterdir()) == []


def test_missing_runtime_dependency_is_gap_not_native_grant(prep):
    (prep["go"] / "pkg/tool/darwin_arm64/compile").unlink()
    result = prep["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    root = get_created(prep, result)
    assert "GO_COMPILE\tMISSING_OR_NONCANONICAL" in (root / "evidence/inputs-candidate.tsv").read_text()
    assert "STATUS=PREPARATION_CANDIDATE_CREATED_NOT_QUALIFIED" in result.stdout
