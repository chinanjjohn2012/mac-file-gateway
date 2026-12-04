"""SAFE T0 only: pinned metadata and synthetic curl/plutil/OS probes.

No native candidate tool, network, wheel import, installation or real Git.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from tools import local_mvp_dependency_plan as plan

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/local_mvp_wheels.sh"
LOCK = ROOT / "tools/local_mvp_wheels_cp314_arm64.sha256"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    path.chmod(mode)
    return path


def test_locked_versions_only_change_three_platform_wheels_and_pip_seed():
    old = (ROOT / "ci/wheel-locks/macos-15-arm64-3.13.sha256").read_text()
    rows = plan.parse_lock(LOCK.read_bytes())
    actual = {w.filename: w.sha256 for w in rows}
    changed = 0
    for line in old.splitlines():
        sha, name = line.split("  ")
        if "-cp313-cp313-" in name:
            changed += 1
            candidate = name.replace("-cp313-cp313-", "-cp314-cp314-")
            assert candidate in actual and actual[candidate] != sha
        else:
            assert actual[name] == sha
    assert changed == 3
    assert len(rows) == 37
    assert plan.PIP_BOOTSTRAP in actual
    assert len({w.name for w in rows}) == 37
    assert next(w for w in rows if w.name == "mcp").version == "2.3.0"


def test_plan_is_exact_offline_and_nonoperative(tmp_path):
    base = tmp_path / "mfg-local-m1.synthetic"
    control = tmp_path / "control"
    result = plan.build_plan(str(base), str(control), LOCK.read_bytes())
    assert not base.exists()
    assert result["native"] == "NOT_RUN"
    assert result["apply_mode"] == "ABSENT"
    assert result["first_foreign_preparation_qualified"] is False
    assert result["actual_pipenv_lock"] == "NOT_GENERATED"
    assert result["selected_tools_candidate"]["python"] == str(base / "runtime-python/bin/python")
    files = result["files_to_create_exclusively"]
    runtime = files[str(base / "dependency-preparation/runtime-requirements.txt")]
    pipenv = files[str(base / "dependency-preparation/pipenv-requirements.txt")]
    assert len(runtime.splitlines()) == 37
    assert len(pipenv.splitlines()) == 6
    assert "mcp==2.3.0 --hash=sha256:" in runtime
    assert "pytest==9.1.1 --hash=sha256:" in pipenv
    assert all("--hash=sha256:" in line for line in runtime.splitlines() + pipenv.splitlines())
    assert all(not key.endswith("Pipfile.lock") for key in files)
    pipfile = files[str(base / "fixtures/six/workspace/py-pipenv/Pipfile")]
    assert 'url = "file://' in pipfile and "https://" not in pipfile
    for path in [*files, *result["directories_to_create_exclusively"]]:
        assert Path(path).is_relative_to(base)
    steps = {s["step"]: s for s in result["steps"]}
    for label in ("runtime", "pipenv"):
        create = steps[label + "_create_copied_venv"]
        pre = steps[label + "_copied_prefix_before_install"]
        install = steps[label + "_offline_resolve_and_install"]
        assert create["argv"][:5] == [plan.BASE_PYTHON, "-I", "-S", "-B", "-m"]
        assert "--without-pip" in create["argv"] and "--copies" in create["argv"]
        assert "-S" in pre["argv"] and "-S" in install["argv"]
        assert pre["required_gate"] == "COPIED_VENV_EXECUTABLE_AND_CFG_ATTESTED_BEFORE_LAUNCH"
        assert "--require-hashes" in install["argv"]
        assert "--no-index" in install["argv"] and "--only-binary=:all:" in install["argv"]
        assert "--ignore-installed" in install["argv"] and "--prefix" in install["argv"]
        assert "--no-compile" in install["argv"]
        assert install["env"]["PIP_CONFIG_FILE"] == "/dev/null"
        assert steps[label + "_prefix_probe"]["required_gate"] == "ACTUAL_INSTALLED_FILES_AND_STARTUP_HOOKS_ATTESTED"
    assert steps["pipenv_generate_actual_lock"]["argv"] == [plan.PIPENV, "lock"]
    assert steps["pipenv_generate_actual_lock"]["env"]["PIP_NO_INDEX"] == "1"
    assert steps["mixed_init_local_only"]["argv"][-2] == "init"
    assert "--no-hardlinks" in steps["product_local_clone_without_checkout"]["argv"]
    assert steps["product_exact_checkout"]["argv"][-1] == plan.PRODUCT_HEAD
    assert all(s["execution_status"] == "NOT_RUN" for s in result["steps"])
    assert all("HOME" not in s["env"] for s in result["steps"])
    assert all("push" not in s["argv"] and "fetch" not in s["argv"] for s in result["steps"])


@pytest.mark.parametrize("operation", ["--apply", "--install", "--run", "--fetch"])
def test_plan_cli_refuses_executing_operations(operation, capsys):
    assert plan.main([operation, "/tmp/mfg-local-m1.synthetic", "/tmp/control"]) == 78
    assert "PREPARATION_EXECUTION_NOT_QUALIFIED" in capsys.readouterr().err


def test_plan_refuses_drift_and_wrong_domain():
    raw = LOCK.read_bytes()
    with pytest.raises(ValueError):
        plan.parse_lock(raw + b"\n")
    for path in ("/tmp/real-project", "/tmp/mfg-local-m1.bad/../x", "/tmp//mfg-local-m1.bad"):
        with pytest.raises(ValueError):
            plan.build_plan(path, "/tmp/control", raw)


@pytest.fixture
def acquisition(tmp_path):
    tmp_path = tmp_path.resolve()
    root = tmp_path / "mfg-local-m1.synthetic"
    root.mkdir(mode=0o700)
    evidence = root / "evidence"
    evidence.mkdir(mode=0o700)
    control = tmp_path / "control"
    probes = tmp_path / "probes"
    probes.mkdir()
    payload = b"synthetic archive bytes, never executed\n"
    filename = "pytest-9.1.1-py3-none-any.whl"
    url = "https://files.pythonhosted.org/packages/aa/bb/" + "c"*60 + "/" + filename
    wheel_sha = digest(payload)
    raw = wheel_sha + "  " + filename + "\n"
    lock = put(control / "tools/local_mvp_wheels_cp314_arm64.sha256", raw)
    candidate = put(evidence / "inputs-candidate.tsv", f"ROOT\t{root}\nUID\t501\n")
    log = tmp_path / "network.log"
    put(tmp_path / "wheel.bin", payload)
    metadata = {"info": {"version": "9.1.1"}, "urls": [
        {"filename": filename, "digests": {"sha256": wheel_sha},
         "url": url, "packagetype": "bdist_wheel", "yanked": False}]}
    meta_file = put(tmp_path / "metadata.json", json.dumps(metadata))
    status_file = put(tmp_path / "response-status", "200")
    fake_id = put(probes / "id", "#!/bin/bash\ncase \"$1\" in -u|-ru) printf '501\\n';; *) exit 99;; esac\n", 0o700)
    fake_uname = put(probes / "uname", "#!/bin/bash\ncase \"$1\" in -s) printf 'Darwin\\n';; -m) printf 'arm64\\n';; *) exit 99;; esac\n", 0o700)

    def stub(name, code):
        return put(probes / name, "#!" + sys.executable + "\n" + code, 0o700)

    fake_stat = stub("stat", """
import os, stat, sys
s = os.stat(sys.argv[-1])
m = format(stat.S_IMODE(s.st_mode), "o")
formats = {"%u:%Lp": f"501:{m}", "%u:%Lp:%l": f"501:{m}:{s.st_nlink}", "%z": str(s.st_size)}
print(formats[sys.argv[2]])
""")
    fake_plutil = stub("plutil", """
import json, sys
a = sys.argv[1:]
value = json.load(open(a[-1]))
for part in a[1].split("."):
    value = value[int(part)] if isinstance(value, list) else value[part]
kind = a[a.index("-expect")+1]
if kind == "array":
    assert isinstance(value, list)
    print(len(value))
elif kind == "bool":
    assert type(value) is bool
    print(str(value).lower())
else:
    assert isinstance(value, str)
    print(value)
""")
    fake_curl = stub("curl", f"""
from pathlib import Path
import sys
a = sys.argv[1:]
assert a[0] == "-q" and "--location" not in a and "-L" not in a
assert a[a.index("--proto")+1] == "=https"
assert a[a.index("--noproxy")+1] == "*"
url = a[-1]
assert url in ({'https://pypi.org/pypi/pytest/9.1.1/json'!r}, {url!r})
with open({str(log)!r}, "a") as out:
    out.write(url + "\\n")
destination = Path(a[a.index("--output")+1])
assert destination.is_file() and not destination.is_symlink()
source = Path({str(meta_file)!r} if url.startswith("https://pypi.org/") else {str(tmp_path / "wheel.bin")!r})
destination.write_bytes(source.read_bytes())
print(Path({str(status_file)!r}).read_text(), end="")
""")
    text = SCRIPT.read_text()
    replacements = {
        "/usr/bin/id": str(fake_id), "/usr/bin/uname": str(fake_uname),
        "/usr/bin/stat": str(fake_stat), "/usr/bin/plutil": str(fake_plutil),
        "/usr/bin/curl": str(fake_curl), "COUNT=37": "COUNT=1",
        plan.LOCK_SHA256: digest(raw.encode()),
        # Historical acquisition remains pinned to the original candidate.
        # The recovery initializer binds a different, derived candidate.
        "d0e7078e07e6e8b3b673eff238382d29e506d0d46fa965d0e0135093bfd1a075": digest(candidate.read_bytes()),
    }
    for old, new in replacements.items():
        assert old in text
        text = text.replace(old, new)
    entry = put(control / "tools/local_mvp_wheels.sh", text)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": str(tmp_path)}

    def run(mode="--download-only", extra_env=None):
        return subprocess.run(["/bin/bash", "--noprofile", "--norc", str(entry),
                               mode, str(root)], cwd=control,
                              env={**env, **(extra_env or {})},
                              text=True, capture_output=True, timeout=30)

    return dict(run=run, root=root, lock=lock, candidate=candidate, meta=meta_file,
                payload=tmp_path/"wheel.bin", status=status_file, log=log,
                url=url, filename=filename)


def test_download_only_and_verify_without_network_retry(acquisition):
    a = acquisition
    result = a["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    root = a["root"]
    assert "WHEELHOUSE_BYTES_VERIFIED_NOT_QUALIFIED" in result.stdout
    assert "INSTALL=NOT_RUN" in result.stdout and "NATIVE=NOT_RUN" in result.stdout
    assert "WHEEL_FILES=1" in result.stdout
    assert "WHEEL_SOURCE_INDEX_SHA256=" in result.stdout
    assert (root/"wheelhouse"/a["filename"]).read_bytes() == a["payload"].read_bytes()
    assert stat.S_IMODE((root/"wheelhouse").stat().st_mode) == 0o700
    assert a["log"].read_text().splitlines() == ["https://pypi.org/pypi/pytest/9.1.1/json", a["url"]]
    old = a["log"].read_bytes()
    verify = a["run"]("--verify-only")
    assert verify.returncode == 0, verify.stdout + verify.stderr
    assert "WHEEL_SOURCE_INDEX=NOT_REVERIFIED" in verify.stdout
    assert a["run"]().returncode == 78
    assert a["log"].read_bytes() == old


@pytest.mark.parametrize("mutation,reason", [
    ("digest", "RELEASE_IDENTITY"), ("yanked", "RELEASE_IDENTITY"),
    ("redirect-url", "RELEASE_URL"), ("duplicate", "RELEASE_URL"),
    ("http-status", "HTTP_STATUS"), ("archive", "ARCHIVE_HASH"),
])
def test_untrusted_source_or_archive_refuses_and_keeps_failed_attempt(acquisition, mutation, reason):
    a = acquisition
    m = json.loads(a["meta"].read_text())
    if mutation == "digest":
        m["urls"][0]["digests"]["sha256"] = "0"*64
    elif mutation == "yanked":
        m["urls"][0]["yanked"] = True
    elif mutation == "redirect-url":
        m["urls"][0]["url"] = "https://other.invalid/" + a["filename"]
    elif mutation == "duplicate":
        m["urls"].append(m["urls"][0])
    elif mutation == "http-status":
        a["status"].write_text("302")
    else:
        a["payload"].write_text("wrong bytes")
    a["meta"].write_text(json.dumps(m))
    result = a["run"]()
    assert result.returncode == 78, result.stdout + result.stderr
    assert "BLOCKED_WHEEL_" + reason in result.stderr
    assert "WHEELHOUSE_BYTES_VERIFIED_NOT_QUALIFIED" not in result.stdout
    assert (a["root"]/"wheel-acquisition"/"started").is_file()
    log = a["log"].read_bytes()
    assert len(log.splitlines()) == (2 if mutation == "archive" else 1)
    assert a["run"]().returncode == 78
    assert a["log"].read_bytes() == log


@pytest.mark.parametrize("mutation,reason", [
    ("candidate", "INPUT_CANDIDATE"), ("lock", "LOCK"),
    ("env", "AMBIENT"), ("permission", "ROOT"),
])
def test_refuses_before_contact(acquisition, mutation, reason):
    a = acquisition
    env = None
    if mutation == "candidate":
        a["candidate"].write_text("changed")
    elif mutation == "lock":
        a["lock"].write_text("changed")
    elif mutation == "env":
        env = {"HTTPS_PROXY": "SYNTHETIC_VALUE"}
    else:
        a["root"].chmod(0o750)
    result = a["run"](extra_env=env)
    assert result.returncode == 78, result.stdout + result.stderr
    assert "BLOCKED_WHEEL_" + reason in result.stderr
    assert not a["log"].exists()
    assert not (a["root"]/"wheelhouse").exists()
    assert "SYNTHETIC_VALUE" not in result.stderr + result.stdout


@pytest.mark.parametrize("mutation", ["extra", "symlink", "bytes", "mode"])
def test_verify_refuses_file_set_or_identity_drift(acquisition, mutation):
    a = acquisition
    assert a["run"]().returncode == 0
    wheelhouse = a["root"]/"wheelhouse"
    wheel = wheelhouse/a["filename"]
    if mutation == "extra":
        put(wheelhouse/".extra", "unapproved")
    elif mutation == "symlink":
        wheel.unlink()
        wheel.symlink_to(a["payload"])
    elif mutation == "bytes":
        wheel.write_text("changed")
    else:
        wheel.chmod(0o644)
    original = a["log"].read_bytes()
    result = a["run"]("--verify-only")
    assert result.returncode == 78, result.stdout + result.stderr
    assert a["log"].read_bytes() == original


def test_shell_does_not_expose_apply_install_or_native_entry(acquisition):
    for mode in ("--install", "--run", "--apply"):
        r = acquisition["run"](mode)
        assert r.returncode == 78
        assert "BLOCKED_WHEEL_CONSENT" in r.stderr
    assert not acquisition["log"].exists()
