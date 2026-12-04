"""LOCAL-M1 initializer T0: synthetic archives, records, path selection,
Git metadata, original-child receipts and first-foreign refusal. No actual
Mac candidate Python/Pipenv/Go, installation, Git command or network.
"""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import time
import zipfile

import pytest

from tools import local_mvp_dependency_plan as plan
from tools import local_mvp_initialize as init

ROOT = Path(__file__).resolve().parents[1]


def put(p, data, mode=0o600):
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    p.write_bytes(data.encode() if isinstance(data, str) else data)
    p.chmod(mode)
    return p


def record_rows(contents, self_name):
    b = io.StringIO()
    writer = csv.writer(b, lineterminator="\n")
    for name, data in sorted(contents.items()):
        writer.writerow((name, init.encoded_hash(data), len(data)))
    writer.writerow((self_name, "", ""))
    return b.getvalue().encode()


# CPython v3.14.7 Lib/venv/__init__.py setup_python adds U+1D70B + thon
# on UTF-8 POSIX; this is an inert reproduction of the operator's event
# 002 observed file/dir shape, not execution of the observed binaries.
CP314_ALIAS = "\U0001d70bthon"


def make_observed_seed(base_python, venv, *, extra_alias=True):
    aliases = ("python", "python3", "python3.14")
    if extra_alias:
        aliases += (CP314_ALIAS,)
    for name in aliases:
        put(venv / "bin" / name, base_python.read_bytes(), 0o755)
    for name in ("activate", "activate.csh", "activate.fish", "Activate.ps1"):
        put(venv / "bin" / name, "# inert activation template\n", 0o644)
    (venv / "include").mkdir(mode=0o700)
    (venv / "lib/python3.14/site-packages").mkdir(parents=True, mode=0o700)
    put(venv / ".gitignore", "# Created by venv\n*\n")
    put(venv / "pyvenv.cfg",
        f"home = {base_python.parent}\ninclude-system-site-packages = false\n"
        f"version = 3.14.7\nexecutable = {base_python}\n")
    return venv / "bin" / CP314_ALIAS


@pytest.mark.parametrize("extra_alias", [True, False])
def test_cpython314_observed_seed_shape(tmp_path, extra_alias):
    root = tmp_path.resolve()
    base_python = put(root / "base/bin/python3.14", b"inert interpreter", 0o755)
    venv = root / "venv"
    alias = make_observed_seed(base_python, venv, extra_alias=extra_alias)
    files, dirs = init.capture_venv_seed(venv, base_python)
    assert (alias in files) == extra_alias
    assert len(files) == (10 if extra_alias else 9)
    assert len(dirs) == 5
    init.verify_private_snapshot(venv, (files, dirs))


@pytest.mark.parametrize("mutation,reason", [
    ("wrong_bytes", "COPIED_PYTHON_ALIAS"),
    ("no_exec", "COPIED_PYTHON_ALIAS"),
    ("writable", "PRIVATE_FILE"),
    ("symlink", "PRIVATE_INPUT_LINK"),
    ("hardlink", "PRIVATE_FILE"),
    ("confusable", "VENV_SEED_SET"),
    ("unknown_file", "VENV_SEED_SET"),
    ("unknown_dir", "VENV_SEED_SET"),
    ("site_hook", "VENV_SEED_NOT_EMPTY"),
])
def test_cpython314_seed_alias_refusals(tmp_path, mutation, reason):
    root = tmp_path.resolve()
    base_python = put(root / "base/bin/python3.14", b"inert interpreter", 0o755)
    venv = root / "venv"
    alias = make_observed_seed(base_python, venv)
    if mutation == "wrong_bytes":
        alias.write_bytes(b"wrong interpreter")
    elif mutation == "no_exec":
        alias.chmod(0o644)
    elif mutation == "writable":
        alias.chmod(0o775)
    elif mutation in {"symlink", "hardlink"}:
        alias.unlink()
        if mutation == "symlink":
            alias.symlink_to(base_python)
        else:
            os.link(base_python, alias)
    elif mutation == "confusable":
        alias.rename(venv / "bin" / "\u03c0thon")
    elif mutation == "unknown_file":
        put(venv / "bin" / "unapproved", b"inert")
    elif mutation == "unknown_dir":
        (venv / "unknown").mkdir(mode=0o700)
    elif mutation == "site_hook":
        put(venv / "lib/python3.14/site-packages/unknown.pth", b"# inert\n")
    with pytest.raises(init.Blocked, match=reason):
        init.capture_venv_seed(venv, base_python)


@pytest.mark.parametrize("mutation", ["bytes", "removed", "mode"])
def test_cpython314_seed_alias_cannot_drift_after_capture(tmp_path, mutation):
    root = tmp_path.resolve()
    base_python = put(root / "base/bin/python3.14", b"inert interpreter", 0o755)
    venv = root / "venv"
    alias = make_observed_seed(base_python, venv)
    seed = init.capture_venv_seed(venv, base_python)
    if mutation == "bytes":
        alias.write_bytes(b"changed")
    elif mutation == "removed":
        alias.unlink()
    else:
        alias.chmod(0o644)
    with pytest.raises(init.Blocked, match="PRIVATE_INPUT_SET_DRIFT"):
        init.verify_private_snapshot(venv, seed)


@pytest.fixture
def installed(tmp_path, request):
    base = tmp_path.resolve()
    wheelhouse = base / "wheelhouse"
    wheelhouse.mkdir(mode=0o700)
    venv = base / "venv"
    site = venv / "lib/python3.14/site-packages"
    seed = None
    base_python = None
    if getattr(request, "param", None) == "cpython314":
        base_python = put(base / "base/bin/python3.14", b"inert interpreter", 0o755)
        make_observed_seed(base_python, venv)
        seed = init.capture_venv_seed(venv, base_python)
    else:
        site.mkdir(parents=True, mode=0o700)
    meta = "fixture-1.0.dist-info/"
    rec = meta + "RECORD"
    contents = {
        "fixture/__init__.py": b"VALUE = 42\n",
        meta + "METADATA": b"Name: fixture\nVersion: 1.0\n",
        meta + "WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        meta + "entry_points.txt": b"[console_scripts]\nfixture = fixture:main\n",
    }
    archive = wheelhouse / "fixture-1.0-py3-none-any.whl"
    with zipfile.ZipFile(archive, "w") as z:
        for name, data in contents.items():
            z.writestr(name, data)
        z.writestr(rec, record_rows(contents, rec))
    archive.chmod(0o600)
    w = plan.Wheel("fixture", "1.0", archive.name, init.digest(archive))
    for name, data in contents.items():
        put(site / name, data)
    generated = {
        meta + "INSTALLER": b"pip\n",
        meta + "REQUESTED": b"",
        "../../../bin/fixture": ("#!" + str(venv / "bin/python") + "\n"
                                 "import sys\n"
                                 "from fixture import main\n"
                                 "if __name__ == '__main__':\n"
                                 "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
                                 "    sys.exit(main())\n").encode(),
    }
    for name, data in generated.items():
        put(Path(os.path.abspath(site / name)), data,
            0o700 if name.startswith("../../../bin/") else 0o600)
    put(site / rec, record_rows({**contents, **generated}, rec))
    return dict(base=base, venv=venv, site=site, wheelhouse=wheelhouse,
                rows=(w,), archive=archive, rec=site / rec,
                contents=contents, generated=generated, recname=rec,
                seed=seed, base_python=base_python)


@pytest.mark.parametrize("installed", ["cpython314"], indirect=True)
@pytest.mark.parametrize("mutation", [None, "changed_alias", "extra_bin"])
def test_cpython314_seed_and_installed_record_closure(installed, mutation):
    x = installed
    alias = x["venv"] / "bin" / CP314_ALIAS
    if mutation == "changed_alias":
        alias.write_bytes(b"changed after seed admission")
    elif mutation == "extra_bin":
        put(x["venv"] / "bin" / "unapproved", b"inert")
    args = (x["venv"], x["base_python"], x["wheelhouse"], x["rows"], x["seed"])
    if mutation:
        with pytest.raises(init.Blocked, match="VENV_GENERATED_SET"):
            init.capture_installed_venv(*args)
    else:
        snap, summary = init.capture_installed_venv(*args)
        assert snap[0][alias] == x["seed"][0][alias]
        assert summary["wheels"] == 1
        init.verify_private_snapshot(x["venv"], snap)


def test_actual_record_and_archive_bytes_are_reconciled(installed):
    x = installed
    init.verify_wheelhouse(x["wheelhouse"], x["rows"])
    result = init.verify_installed(x["venv"], x["site"], x["wheelhouse"], x["rows"])
    assert result["wheels"] == 1
    assert result["site_files"] == 7
    assert result["record_files"] == 8
    assert init.HEX64.fullmatch(result["records_sha256"])


@pytest.mark.parametrize("change", ["archive", "source", "extra", "pth", "record_hash",
                                    "outside", "duplicate", "script", "script_body", "link"])
def test_installed_or_archive_drift_is_not_accepted(installed, change):
    x = installed
    if change == "archive":
        x["archive"].write_bytes(x["archive"].read_bytes() + b"x")
    elif change == "source":
        put(x["site"] / "fixture/__init__.py", "VALUE=0\n")
    elif change in {"extra", "pth"}:
        put(x["site"] / ("unlisted.py" if change == "extra" else "unknown.pth"), "synthetic")
    elif change == "record_hash":
        x["rec"].write_text(x["rec"].read_text().replace("sha256=", "sha1=", 1))
    elif change == "outside":
        x["rec"].write_text(x["rec"].read_text() + "../../../../outside,sha256=x,0\n")
    elif change == "duplicate":
        x["rec"].write_text(x["rec"].read_text() + x["rec"].read_text().splitlines()[0] + "\n")
    elif change in {"script", "script_body"}:
        bad = (b"#!/usr/bin/python3\n" if change == "script" else
               ("#!" + str(x["venv"] / "bin/python") + "\n").encode()) + b"# inert wrong body\n"
        put(x["venv"] / "bin/fixture", bad, 0o700)
        x["rec"].write_bytes(record_rows({**x["contents"], **x["generated"],
                                          "../../../bin/fixture": bad}, x["recname"]))
    else:
        source = x["site"] / "fixture/__init__.py"
        outside = put(x["base"] / "shadow.py", source.read_bytes())
        source.unlink()
        source.symlink_to(outside)
    with pytest.raises(init.Blocked):
        init.verify_installed(x["venv"], x["site"], x["wheelhouse"], x["rows"])



# Actual INIT-003 operator diagnostic: thirteen RECORD-bound wrappers, all
# mode 0755. Rebase only the shebang to the temporary test venv. The
# expected body below is literal data, not produced by the controller.
# No user host paths or actual wheel execution in these T0 tests.
OBSERVED_003_ENTRYPOINTS = (
    ("cffi-gen-src", "cffi._cffi_gen_src", "run"),
    ("httpx", "httpx", "main"),
    ("httpx2", "httpx2._main", "main"),
    ("idna", "idna.cli", "main"),
    ("jsonschema", "jsonschema.cli", "main"),
    ("mcp", "mcp.cli", "app"),
    ("pip", "pip._internal.cli.main", "cli"),
    ("pip3", "pip._internal.cli.main", "cli"),
    ("pip3.14", "pip._internal.cli.main", "cli"),
    ("pygmentize", "pygments.cmdline", "main"),
    ("py.test", "_pytest.config", "_console_main"),
    ("pytest", "_pytest.config", "_console_main"),
    ("uvicorn", "uvicorn.main", "main"),
)


def observed_003_script(venv, module, func):
    return (
        f"#!{venv / 'bin/python'}\n"
        f"import sys\nfrom {module} import {func}\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
        f"    sys.exit({func}())\n"
    ).encode("utf-8")


@pytest.mark.parametrize("name,module,func", OBSERVED_003_ENTRYPOINTS)
def test_init003_observed_pip26_3_wrappers(tmp_path, name, module, func):
    # Direct oracle for the generator from actual recorded script shapes.
    venv = tmp_path.resolve() / "venv"
    assert init.expected_console_script(venv, (module, func)) == observed_003_script(
        venv, module, func)


@pytest.mark.parametrize("mutation", [None, "old_template", "wrong_import",
                                      "wrong_suffix", "extra_statement",
                                      "wrong_shebang", "not_executable",
                                      "unlisted_name"])
def test_init003_exact_installed_record_wrapper_gate(tmp_path, mutation):
    # All thirteen recorded scripts through the actual archive/RECORD
    # verifier, with synthetic pinned archive data and a copied venv.
    root = tmp_path.resolve()
    base_python = put(root / "base/bin/python3.14", b"inert interpreter", 0o755)
    venv = root / "venv"
    make_observed_seed(base_python, venv)
    seed = init.capture_venv_seed(venv, base_python)
    site = venv / "lib/python3.14/site-packages"
    wheelhouse = root / "wheelhouse"
    wheelhouse.mkdir(mode=0o700)
    # Include the pip alias and pytest dual-name cases in a single archive.
    # The data-only wheel fixture need not contain actual dependency code.
    meta = "fixture-1.0.dist-info/"
    rec = meta + "RECORD"
    ep = "[console_scripts]\n" + "".join(
        f"{name} = {module}:{func}\n"
        for name, module, func in OBSERVED_003_ENTRYPOINTS
        if name not in {"pip3", "pip3.14"})
    contents = {
        "fixture/__init__.py": b"# inert\n",
        meta + "METADATA": b"Name: fixture\nVersion: 1.0\n",
        meta + "WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        meta + "entry_points.txt": ep.encode("utf-8"),
    }
    archive = wheelhouse / "fixture-1.0-py3-none-any.whl"
    with zipfile.ZipFile(archive, "w") as z:
        for name, data in contents.items():
            z.writestr(name, data)
        z.writestr(rec, record_rows(contents, rec))
    archive.chmod(0o600)
    rows = (plan.Wheel("fixture", "1.0", archive.name, init.digest(archive)),)
    generated = {
        "../../../bin/" + name: observed_003_script(venv, module, func)
        for name, module, func in OBSERVED_003_ENTRYPOINTS
    }
    key = "../../../bin/cffi-gen-src"
    data = generated[key]
    if mutation == "old_template":
        generated[key] = (
            f"#!{venv / 'bin/python'}\n"
            "# -*- coding: utf-8 -*-\nimport re\nimport sys\n"
            "if __name__ == '__main__':\n"
            "    from cffi._cffi_gen_src import run\n"
            "    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n"
            "    sys.exit(run())\n"
        ).encode()
    elif mutation == "wrong_import":
        generated[key] = data.replace(b"from cffi.", b"from shadow.", 1)
    elif mutation == "wrong_suffix":
        generated[key] = data.replace(b"removesuffix('.exe')", b"removesuffix('.py')")
    elif mutation == "extra_statement":
        generated[key] = data + b"# unauthorized extra bytes\n"
    elif mutation == "wrong_shebang":
        generated[key] = data.replace(str(venv / "bin/python").encode(), b"/usr/bin/python3", 1)
    elif mutation == "unlisted_name":
        generated["../../../bin/unlisted"] = data
    for name, body in contents.items():
        put(site / name, body)
    for name, body in generated.items():
        put(Path(os.path.abspath(site / name)), body,
            0o644 if mutation == "not_executable" and name == key else 0o755)
    # Recompute RECORD even for the adverse body: hash agreement alone
    # must never authorize a different generated script.
    put(site / rec, record_rows({**contents, **generated}, rec))
    args = (venv, base_python, wheelhouse, rows, seed)
    if mutation:
        with pytest.raises(init.Blocked, match="GENERATED_SCRIPT"):
            init.capture_installed_venv(*args)
    else:
        snapshot, summary = init.capture_installed_venv(*args)
        assert summary["wheels"] == 1
        assert summary["record_files"] == len(contents) + len(generated) + 1
        init.verify_private_snapshot(venv, snapshot)


def test_copied_interpreter_and_no_system_site(tmp_path):
    root = tmp_path.resolve()
    base = put(root / "base/bin/python3.14", "fake interpreter", 0o755)
    venv = root / "venv"
    target = put(venv / "bin/python", base.read_bytes(), 0o755)
    site = venv / "lib/python3.14/site-packages"
    site.mkdir(parents=True, mode=0o700)
    cfg = put(venv / "pyvenv.cfg",
              f"home = {base.parent}\ninclude-system-site-packages = false\n"
              f"version = 3.14.7\nexecutable = {base}\n")
    assert init.verify_venv(venv, base, empty=True) == site
    cfg.write_text(cfg.read_text().replace("false", "true"))
    with pytest.raises(init.Blocked, match="VENV_CFG_IDENTITY"):
        init.verify_venv(venv, base)
    cfg.write_text(cfg.read_text().replace("true", "false"))
    target.unlink()
    target.symlink_to(base)
    with pytest.raises(init.Blocked):
        init.verify_venv(venv, base)


@pytest.mark.parametrize("mutation", [None, "url", "hash", "version", "extra"])
def test_actual_pip_report_must_bind_exact_local_wheel(installed, mutation):
    x = installed
    w = x["rows"][0]
    row = {"metadata": {"name": "fixture", "version": w.version},
           "download_info": {"url": x["archive"].as_uri(),
                             "archive_info": {"hashes": {"sha256": w.sha256}}}}
    data = {"install": [row]}
    if mutation == "url":
        row["download_info"]["url"] = "https://other.invalid/fixture.whl"
    elif mutation == "hash":
        row["download_info"]["archive_info"]["hashes"]["sha256"] = "0"*64
    elif mutation == "version":
        row["metadata"]["version"] = "2.0"
    elif mutation == "extra":
        data["install"].append(row)
    path = put(x["base"] / "report.json", json.dumps(data))
    if mutation is None:
        init.verify_report(path, x["wheelhouse"], x["rows"])
    else:
        with pytest.raises(init.Blocked):
            init.verify_report(path, x["wheelhouse"], x["rows"])


def test_pipfile_lock_must_be_actual_exact_local_closure(installed):
    x = installed
    index = x["base"] / "simple"
    index.mkdir()
    w = x["rows"][0]
    data = {"_meta": {"hash": {"sha256": "1"*64}, "sources": [
        {"name": "local-wheels", "url": index.as_uri()}]},
        "default": {"fixture": {"version": "==1.0", "hashes": ["sha256:" + w.sha256]}},
        "develop": {}}
    lock = put(x["base"] / "Pipfile.lock", json.dumps(data))
    assert init.verify_pipfile_lock(lock, index, x["rows"]) == init.digest(lock)
    data["_meta"]["sources"][0]["url"] = "https://pypi.org/simple"
    lock.write_text(json.dumps(data))
    with pytest.raises(init.Blocked, match="PIPENV_LOCK_SOURCE"):
        init.verify_pipfile_lock(lock, index, x["rows"])


@pytest.mark.parametrize("bad", [None, "include", "filter", "continuation", "alternate", "link"])
def test_git_source_precheck_no_git_subprocess(tmp_path, bad):
    root = tmp_path.resolve()
    dotgit = root / ".git"
    (dotgit / "objects/info").mkdir(parents=True)
    (dotgit / "refs").mkdir()
    raw = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
    if bad == "include":
        raw += '[include]\n\tpath = /tmp/unapproved\n'
    elif bad == "filter":
        raw += '[filter "x"]\n\tclean = command\n'
    elif bad == "continuation":
        raw += '[remote "origin"]\n\turl = local\\\n[include]\n\tpath = bad\n'
    elif bad == "alternate":
        put(dotgit / "objects/info/alternates", "/tmp/unapproved\n")
    elif bad == "link":
        (dotgit / "objects/ab").symlink_to(root)
    put(dotgit / "config", raw)
    if bad is None:
        assert init.verify_local_git(root) == dotgit
    else:
        with pytest.raises(init.Blocked):
            init.verify_local_git(root)


def test_normal_startup_requires_private_origin_and_no_user_site(tmp_path):
    root = tmp_path.resolve()
    base = put(root / "base/bin/python3.14", "base", 0o755)
    stdlib = base.parent.parent / "lib/python3.14"
    hook = put(stdlib / "sitecustomize.py", "# known\n")
    dyn = stdlib / "lib-dynload"
    dyn.mkdir()
    venv = root / "venv"
    python = put(venv / "bin/python", "base", 0o755)
    site = venv / "lib/python3.14/site-packages"
    module = put(site / "pytest/__init__.py", "synthetic")
    work = root / "work"
    work.mkdir()
    data = {"version": [3,14,7], "prefix": str(venv),
            "base_prefix": str(base.parent.parent), "executable": str(python),
            "user_site": False, "path": ["", str(stdlib), str(dyn), str(site)],
            "sitecustomize": str(hook), "modules": {"pytest": str(module)}}
    assert init.verify_normal_startup(json.dumps(data), venv, base, work, {}, ["pytest"]) == data
    data["path"].append(str(root))
    with pytest.raises(init.Blocked, match="NORMAL_STARTUP_PATH"):
        init.verify_normal_startup(json.dumps(data), venv, base, work, {}, ["pytest"])
    data["path"].pop()
    data["user_site"] = True
    with pytest.raises(init.Blocked, match="NORMAL_STARTUP_PREFIX"):
        init.verify_normal_startup(json.dumps(data), venv, base, work, {}, ["pytest"])


def test_one_child_original_receipt_no_retry(tmp_path, monkeypatch):
    event = tmp_path.resolve()
    calls = []
    class FakeChild:
        pid = 42
        def poll(self):
            return 7
        def kill(self):
            pytest.fail("no kill")
        def terminate(self):
            pytest.fail("no terminate")
    def popen(argv, **kw):
        calls.append(argv)
        assert kw["stdin"] == subprocess.DEVNULL
        kw["stdout"].write(b"raw output")
        return FakeChild()
    monkeypatch.setattr(init.subprocess, "Popen", popen)
    step = {"step": "fixture", "argv": ["/bin/false"], "cwd": str(event), "env": {}}
    with pytest.raises(init.Blocked, match="PREPARATION_CHILD_FAILED"):
        init.run_child(step, event, 1, time.monotonic()+30, lambda **kw: None)
    assert calls == [["/bin/false"]]
    assert json.loads((event/"01-fixture.exit.json").read_text())["returncode"] == 7
    with pytest.raises(FileExistsError):
        init.run_child(step, event, 1, time.monotonic()+30, lambda **kw: None)
    assert len(calls) == 1


def test_unknown_exit_keeps_pid_and_never_terminates(tmp_path, monkeypatch):
    event = tmp_path.resolve()
    calls = []
    class FakeChild:
        pid = 43
        def poll(self):
            return None
        def kill(self):
            pytest.fail("no kill")
        def terminate(self):
            pytest.fail("no terminate")
    def popen(*a, **kw):
        calls.append(a)
        return FakeChild()
    monkeypatch.setattr(init.subprocess, "Popen", popen)
    def live(*, full=True):
        if not full:
            raise init.Blocked("REVOKED")
    step = {"step": "fixture", "argv": ["/bin/false"], "cwd": str(event), "env": {}}
    with pytest.raises(init.Blocked, match="REVOKED"):
        init.run_child(step, event, 1, time.monotonic()+30, live)
    assert len(calls) == 1
    assert (event/"01-fixture.pid.json").exists()
    assert not (event/"01-fixture.exit.json").exists()


@pytest.mark.parametrize("mode", ["--run", "--install", "--apply", "--prepare"])
def test_no_direct_unreviewed_cli(mode, capsys):
    assert init.main([mode]) == 78
    assert "REVIEWED_PREPARATION_BOOTSTRAP_REQUIRED" in capsys.readouterr().err


def test_shell_syntax_and_unapproved_mode():
    shell = ROOT / "tools/local_mvp_initialize.sh"
    subprocess.run(["/bin/bash", "-n", str(shell)], check=True)
    result = subprocess.run(["/bin/bash", "--noprofile", "--norc", str(shell), "--run"],
                            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
                            capture_output=True, text=True)
    assert result.returncode == 78
    assert "BLOCKED_INITIALIZE_CONSENT" in result.stderr


@pytest.fixture
def bootstrap(tmp_path):
    # Replace only OS probes and pinned fixture paths/digests in a temporary
    # copy. The final executable is a shell sentinel, NOT candidate Python.
    import shlex
    import sys
    base = tmp_path.resolve()
    root = base / "mfg-local-m1.synthetic"
    control = base / "control"
    brew = base / "homebrew"
    framework = brew / "Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14"
    pipenv = brew / "Cellar/pipenv/2026.7.1/libexec"
    global_site = brew / "lib/python3.14/site-packages"
    library = base / "Library/Python"
    marker = base / "bootstrap-sentinel"
    probes = base / "probes"
    for p in (root, root/"evidence", root/"events", root/"wheelhouse",
              root/"wheel-acquisition", root/"fixtures", control, probes, global_site):
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
    python = put(framework/"bin/python3.14",
                 "#!/bin/bash\nprintf '%s\\n' \"$@\" > " + shlex.quote(str(marker))
                 + "\nIFS= read -r live_token <&9 || exit 92\n"
                 + "live_sha=$(printf '%s\\n' \"$live_token\" | /usr/bin/shasum -a 256)\n"
                 + "continuation=" + shlex.quote(str(root/"events/dependency-initialize/continuation")) + "\n"
                 + "[[ $(/usr/bin/sed -n '1p' \"$continuation\") = \"$$\" && "
                 + "$( /usr/bin/sed -n '2p' \"$continuation\") = \"${live_sha%% *}\" ]] || exit 93\n"
                 + "unset live_token live_sha\nprintf 'T0_BOOTSTRAP_SENTINEL_ONLY\\n'\n", 0o700)
    dylib = put(framework/"Python", "synthetic framework")
    stdlib = framework/"lib/python3.14"
    put(stdlib/"sitecustomize.py", "# synthetic hook\n")
    put(stdlib/"email/policy.py", "# synthetic baseline source\n")
    (stdlib/"site-packages").symlink_to(global_site)
    pe = put(pipenv/"bin/pipenv", "not executed", 0o700)
    (pipenv/"bin/python").symlink_to(python)
    ca = put(brew/"etc/ca-certificates/cert.pem", "synthetic public CA data")
    ca_alias = global_site/"certifi/cacert.pem"
    ca_cellar = brew/"Cellar/certifi/2026.7.22/lib/python3.14/site-packages/certifi/cacert.pem"
    for alias in (ca_alias, ca_cellar):
        alias.parent.mkdir(parents=True, exist_ok=True)
        alias.symlink_to(ca)
    git = put(brew/"Cellar/git/1/bin/git", "#!/bin/bash\nexit 99\n", 0o700)
    git_exec = brew/"Cellar/git/1/libexec/git-core"
    git_exec.mkdir(parents=True)
    def listing(p):
        paths = sorted((str(f) for f in p.rglob("*") if f.is_file() and not f.is_symlink()),
                       key=os.fsencode)
        return "".join(sorted(init.digest(Path(f))+"  "+f+"\n" for f in paths))
    def links(p):
        return "".join(f+"\n" for f in sorted(
            (str(f) for f in p.rglob("*") if f.is_symlink()), key=os.fsencode))
    def hash_text(t):
        return hashlib.sha256(t.encode()).hexdigest()
    stdhash = listing(stdlib)
    stdlinks = links(stdlib)
    pehash = listing(pipenv)
    pelinks = links(pipenv)
    for name, data in (("cpython_stdlib.sha256", stdhash), ("cpython_stdlib.links", stdlinks),
                       ("pipenv_libexec.sha256", pehash), ("pipenv_libexec.links", pelinks)):
        put(root/"evidence"/name, data)
    current_stdlib = put(root/"evidence/cpython_stdlib.current.candidate", stdhash)
    candidate = put(root/"evidence/inputs-candidate.tsv",
                    f"ROOT\t{root}\nCONTROL_DIRECTORY\t{control}\nUID\t501\n")
    selected = put(root/"evidence/initialize-selected.sha256",
                   init.digest(git)+"  "+str(git)+"\n"+
                   init.digest(ca)+"  "+str(ca)+"\n")
    link_lock = put(root/"evidence/initialize-selected.links",
                    "".join(f"{p}\t{os.readlink(p)}\n" for p in
                            (stdlib/"site-packages", pipenv/"bin/python")))
    absent_paths = [library/"3.14/site-packages", brew/"opt/certifi/lib/python3.14/site-packages",
                    brew/"opt/python-tk@3.14/libexec", brew/"opt/python-gdbm@3.14/libexec",
                    framework/"lib/python314.zip", framework/"bin/python._pth",
                    framework/"bin/python3.14._pth", framework/"bin/pyvenv.cfg", framework/"pyvenv.cfg"]
    absent = put(root/"evidence/initialize-selected.absent", "".join(str(p)+"\n" for p in absent_paths))
    dirs = put(root/"evidence/initialize-selected.dirs",
               "".join(f"{p}\t{p}\t{hash_text(''.join(str(c)+chr(10) for c in sorted(p.iterdir())))}\n"
                       for p in (global_site, git_exec)))
    wheel = put(root/"wheelhouse/fixture-1.0-py3-none-any.whl", "synthetic, no import")
    wl = put(control/"tools/local_mvp_wheels_cp314_arm64.sha256",
             init.digest(wheel)+"  "+wheel.name+"\n")
    sources = put(root/"wheel-acquisition/sources.tsv", "synthetic evidence\n")
    put(root/"fixtures/synthetic.txt", "synthetic fixture\n")
    fixtures = put(root/"evidence/fixtures.sha256", listing(root/"fixtures"))
    put(control/"tools/local_mvp_initialize.py", "# sentinel only\n")
    head = "a"*40
    put(control/".git/HEAD", head+"\n")
    def stub(name, code):
        return put(probes/name, "#!"+sys.executable+"\n"+code, 0o700)
    fake_id = put(probes/"id", "#!/bin/bash\ncase \"$1\" in -u|-ru) printf '501\\n';; *) exit 99;; esac\n", 0o700)
    fake_uname = put(probes/"uname", "#!/bin/bash\ncase \"$1\" in -s) printf 'Darwin\\n';; -m) printf 'arm64\\n';; *) exit 99;; esac\n", 0o700)
    fake_sw = put(probes/"sw_vers", "#!/bin/bash\ncase \"$1\" in -productVersion) printf '26.6.2\\n';; -buildVersion) printf '25G83\\n';; *) exit 99;; esac\n", 0o700)
    fake_ioreg = put(probes/"ioreg", "#!/bin/bash\nprintf '\"IOPlatformUUID\" = \"SYNTHETIC-ID\"\\n'\n", 0o700)
    fake_stat = stub("stat", """
import os,stat,sys
s=os.stat(sys.argv[-1]); m=format(stat.S_IMODE(s.st_mode),'o')
print({'%u:%Lp':f'501:{m}','%u:%Lp:%l':f'501:{m}:{s.st_nlink}'}[sys.argv[2]])
""")
    fake_plutil = stub("plutil", """
import json,sys
a=sys.argv[1:]
v=json.load(open(a[-1]))[a[1]]
t=a[a.index('-expect')+1]
assert (t=='string' and type(v) is str) or (t=='integer' and type(v) is int)
print(v)
""")
    text = (ROOT/"tools/local_mvp_initialize.sh").read_text()
    replacements = {
        "/opt/homebrew": str(brew), "/Library/Python": str(library),
        "/usr/bin/id": str(fake_id), "/usr/bin/uname": str(fake_uname),
        "/usr/bin/sw_vers": str(fake_sw), "/usr/sbin/ioreg": str(fake_ioreg),
        "/usr/bin/stat": str(fake_stat), "/usr/bin/plutil": str(fake_plutil),
        init.INPUT_SHA256: init.digest(candidate), init.WHEEL_SHA256: init.digest(wl),
        init.SOURCES_SHA256: init.digest(sources), init.BASE_SHA256: init.digest(python),
        init.CA_SHA256: init.digest(ca),
        "b112695af23f5e46d84a7c4ef6057603b70b94aacc32e9d548808c2875759d47": init.digest(dylib),
        "5e30c5f6fb6d3901b382443d8af985cd1aef7493e05874792cb36ae577c57780": init.digest(pe),
        "345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24": hash_text(stdhash),
        "cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e": hash_text(stdlinks),
        "d648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329": hash_text(pehash),
        "5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d": hash_text(pelinks),
        init.FIXTURE_SHA256: init.digest(fixtures),
        '"$count" -gt 472': '"$count" -gt 2',
        '= 37 ]]': '= 1 ]]',
    }
    for old, new in replacements.items():
        assert old in text, old
        text = text.replace(old, new)
    shell = put(control/"tools/local_mvp_initialize.sh", text)
    manifest = put(control/"MANIFEST.sha256", "".join(
        init.digest(p)+"  ./"+p.relative_to(control).as_posix()+"\n"
        for p in sorted((control/"tools").iterdir())))
    grant = {
        "scope": "LOCAL_M1_PRIVATE_OFFLINE_INITIALIZATION", "root": str(root),
        "control": str(control), "uid": 501, "attempt": 1, "run_id": "synthetic-t0-event",
        "design": init.DESIGN, "parent": init.PARENT,
        "design_sha256": "91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90",
        "parent_sha256": "513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85",
        "product_head": init.PRODUCT_HEAD, "product_tree": init.PRODUCT_TREE,
        "input_candidate_sha256": init.digest(candidate), "wheel_lock_sha256": init.digest(wl),
        "source_index_sha256": init.digest(sources), "expires_epoch": int(time.time())+600,
        "budget_seconds": 300, "owner_approval": "https://github.com/chinanjjohn2012/mac-file-gateway/pull/122#issuecomment-1",
        "standards_review": "https://github.com/chinanjjohn2012/mac-file-gateway/pull/122#pullrequestreview-2",
        "spec_review": "https://github.com/chinanjjohn2012/mac-file-gateway/pull/122#pullrequestreview-3",
        "host_sha256": hash_text("SYNTHETIC-ID\n"), "control_head": head, "control_tree": "b"*40,
        "control_manifest_sha256": init.digest(manifest), "control_manifest_rows": 3,
        "selected_sha256": init.digest(selected), "selected_links_sha256": init.digest(link_lock),
        "selected_absent_sha256": init.digest(absent), "selected_dirs_sha256": init.digest(dirs),
        "cpython_stdlib_sha256": init.digest(current_stdlib),
        "git_executable": str(git), "git_exec_path": str(git_exec),
    }
    approval = put(root/"evidence/initialize-approval.json", json.dumps(grant))
    def run(sha=None, env=None):
        # Synthetic grant assembly only. Production receives immutable
        # externally approved bytes, never re-baselines during admission.
        actual = init.digest(approval)
        bundle = root/"evidence/initialization-grants"/actual
        bundle.parent.mkdir(mode=0o700, exist_ok=True)
        bundle.mkdir(mode=0o700, exist_ok=True)
        members = (("initialize-approval.json", approval),
                   ("initialize-selected.sha256", selected),
                   ("initialize-selected.links", link_lock),
                   ("initialize-selected.absent", absent),
                   ("initialize-selected.dirs", dirs),
                   ("cpython_stdlib.sha256", current_stdlib))
        for name, source in members:
            target = bundle/name
            if target.exists():
                assert target.read_bytes() == source.read_bytes()
            else:
                put(target, source.read_bytes())
        return subprocess.run(["/bin/bash", "--noprofile", "--norc", str(shell),
                               "--initialize-reviewed-preparation", str(root),
                               init.digest(approval) if sha is None else sha],
                              cwd=control, env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin",
                              "LC_ALL":"C","HOME":str(base), **(env or {})},
                              capture_output=True, text=True, timeout=90)
    return dict(run=run, root=root, control=control, marker=marker, python=python,
                wheel=wheel, approval=approval, grant=grant, global_site=global_site,
                absent_paths=absent_paths, ca=ca, ca_alias=ca_alias,
                ca_cellar=ca_cellar, selected=selected, pipenv_python=pipenv/"bin/python",
                stdlib=stdlib, current_stdlib=current_stdlib, listing=listing)


def test_shell_full_synthetic_gate_consumes_before_sentinel_and_refuses_replay(bootstrap):
    b = bootstrap
    result = b["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "T0_BOOTSTRAP_SENTINEL_ONLY" in result.stdout
    event = b["root"]/"events/dependency-initialize/consumed"
    assert event.read_text() == init.digest(b["approval"])+"\n"
    assert b["marker"].read_text().splitlines()[:3] == ["-I", "-S", "-B"]
    before = b["marker"].stat().st_mtime_ns
    again = b["run"]()
    assert again.returncode == 78
    assert "ALREADY_CONSUMED" in again.stderr
    assert b["marker"].stat().st_mtime_ns == before


@pytest.mark.parametrize("mutation,reason", [
    ("approval", "APPROVAL"), ("expired", "EXPIRED_OR_BUDGET"),
    ("source", "CONTROL_SET"), ("tool", "PYTHON"), ("wheel", "WHEEL_DRIFT"),
    ("startup", "DIRECTORY_SET"), ("redirect", "ABSENT_DRIFT"), ("ambient", "AMBIENT"),
    ("ca_drift", "SELECTED_FILE"), ("ca_unselected", "CA_SELECTED"),
    ("ca_alias", "CA_ALIAS"), ("pipenv_alias", "PIPENV_INTERPRETER"),
])
def test_shell_refuses_before_first_foreign(bootstrap, mutation, reason):
    b = bootstrap
    sha = None
    env = None
    if mutation == "approval":
        sha = "0"*64
    elif mutation == "expired":
        b["grant"]["expires_epoch"] = int(time.time())-5
        b["approval"].write_text(json.dumps(b["grant"]))
    elif mutation == "source":
        put(b["control"]/"untracked.py", "unexpected")
    elif mutation == "tool":
        b["python"].write_text("changed")
    elif mutation == "wheel":
        b["wheel"].write_text("changed")
    elif mutation == "startup":
        put(b["global_site"]/"unknown.pth", "unapproved")
    elif mutation == "redirect":
        put(b["absent_paths"][-1], "unapproved")
    elif mutation == "ambient":
        env = {"PYTHONPATH":"SYNTHETIC_DO_NOT_PRINT"}
    elif mutation == "ca_drift":
        b["ca"].write_text("changed")
    elif mutation == "ca_unselected":
        b["selected"].write_text("".join(line for line in
            b["selected"].read_text().splitlines(keepends=True)
            if not line.rstrip().endswith("  "+str(b["ca"]))))
        b["grant"]["selected_sha256"] = init.digest(b["selected"])
        b["approval"].write_text(json.dumps(b["grant"]))
    elif mutation == "ca_alias":
        b["ca_alias"].unlink()
        b["ca_alias"].symlink_to(b["python"])
    elif mutation == "pipenv_alias":
        b["pipenv_python"].unlink()
        b["pipenv_python"].symlink_to(b["ca"])
    result = b["run"](sha, env)
    assert result.returncode == 78, result.stdout + result.stderr
    assert "BLOCKED_INITIALIZE_"+reason in result.stderr
    assert not b["marker"].exists()
    assert not (b["root"]/"events/dependency-initialize").exists()
    assert "SYNTHETIC_DO_NOT_PRINT" not in result.stdout + result.stderr


def test_original_inventory_set_drift_after_bootstrap(tmp_path):
    root = tmp_path.resolve()
    old = put(root / "package/known.py", "# fixed")
    alias = root / "alias"
    alias.symlink_to(old)
    init.verify_inventory_shape(root, {old}, {alias})
    put(root / "package/new.pth", "# inert unexpected input")
    with pytest.raises(init.Blocked, match="INVENTORY_SET_DRIFT"):
        init.verify_inventory_shape(root, {old}, {alias})


@pytest.mark.parametrize("change", ["work", "wheel", "fixture", "index", None])
def test_between_steps_refuses_before_next_child(tmp_path, monkeypatch, change):
    base = tmp_path.resolve()
    root = base / "mfg-local-m1.synthetic"
    control = base / "control"
    event = root / "events/dependency-initialize"
    event.mkdir(parents=True, mode=0o700)
    put(event / "consumed", "synthetic consumed\n")
    fixture = put(root / "fixtures/six/workspace/py-pipenv/test_fixture.py", "# original\n")
    (root / "fixtures/mixed/workspace").mkdir(parents=True, mode=0o700)
    fixture_manifest = put(root / "evidence/fixtures.sha256",
                           init.digest(fixture) + "  " + str(fixture) + "\n")
    monkeypatch.setattr(init, "FIXTURE_SHA256", init.digest(fixture_manifest), raising=False)
    py = put(base / "base/bin/python3.14", "inert interpreter", 0o755)
    monkeypatch.setattr(init, "BASE_SHA256", init.digest(py))
    wheel = put(root / "wheelhouse/fixture.whl", "inert wheel data")
    rows = (plan.Wheel("fixture", "1.0", wheel.name, init.digest(wheel)),)
    put(control / "tools/local_mvp_wheels_cp314_arm64.sha256", "synthetic lock")
    work = root / "dependency-preparation"
    index = work / "simple"
    def fake_plan(*args):
        return {
            "directories_to_create_exclusively": [str(x) for x in (
                work, work/"tmp", work/"pipenv-cache", work/"unused-virtualenvs",
                work/"empty-git-template", work/"empty-git-hooks", index)],
            "files_to_create_exclusively": {str(index/"index.html"): "<html>fixed</html>"},
            "steps": [{"step": "mixed_init_local_only", "argv": ["/usr/bin/git", "init"],
                       "cwd": str(work), "env": {}}],
        }
    monkeypatch.setattr(init.runpy, "run_path", lambda *args: {
        "BASE_PYTHON": str(py), "parse_lock": lambda raw: rows, "build_plan": fake_plan,
    })
    monkeypatch.setattr(init, "verify_local_git", lambda path: path / ".git")
    calls = []
    def runner(step, *args):
        name = step["step"]
        calls.append(name)
        if name == "control_head":
            if change == "work":
                put(work / "json.py", "# inert shadow")
            elif change == "wheel":
                wheel.write_text("drift")
            elif change == "fixture":
                fixture.write_text("drift")
            elif change == "index":
                put(index / "extra.html", "# unexpected index")
            return b"a"*40 + b"\n"
        if name == "control_tree":
            return b"b"*40 + b"\n"
        if name == "control_status":
            return b"dirty"
        pytest.fail("unexpected child")
    grant = {"budget_seconds": 30, "expires_epoch": int(time.time())+60,
             "control_head": "a"*40, "control_tree": "b"*40,
             "git_executable": "/synthetic/git", "git_exec_path": "/synthetic/helpers"}
    with pytest.raises(init.Blocked, match="CONTROL_DIRTY" if change is None else
                       "WORK_INPUT_SET|INPUT_DRIFT|FIXTURE_SET|INDEX_INPUT_SET"):
        init.run_initialization(root, control, grant, event, lambda **kw: None, runner=runner)
    assert calls == (["control_head", "control_tree", "control_status"] if change is None
                     else ["control_head"])
    assert (event / "consumed").read_text() == "synthetic consumed\n"


def test_live_continuation_once_and_stale_consumed_refused(tmp_path):
    event = tmp_path.resolve()
    approval = "1"*64
    token = b"2"*64 + b"\n"
    put(event / "consumed", approval + "\n")
    fd, writer = os.pipe()
    os.close(writer)
    with pytest.raises(init.Blocked, match="BOOTSTRAP"):
        init.claim_bootstrap(event, approval, "synthetic-event", fd=fd)
    assert not (event/"controller-start.json").exists()
    put(event/"continuation", f"{os.getpid()}\n{hashlib.sha256(token).hexdigest()}\n")
    fd, writer = os.pipe()
    os.write(writer, token)
    os.close(writer)
    init.claim_bootstrap(event, approval, "synthetic-event", fd=fd)
    assert json.loads((event/"controller-start.json").read_text())["approval_sha256"] == approval
    fd, writer = os.pipe()
    os.write(writer, token)
    os.close(writer)
    with pytest.raises(init.Blocked, match="BOOTSTRAP"):
        init.claim_bootstrap(event, approval, "synthetic-event", fd=fd)
    assert (event/"consumed").read_text() == approval + "\n"


def test_shell_live_continuation_is_created(bootstrap):
    result = bootstrap["run"]()
    assert result.returncode == 0, result.stdout + result.stderr
    event = bootstrap["root"]/"events/dependency-initialize"
    rows = (event/"continuation").read_text().splitlines()
    assert rows[0].isdigit() and init.HEX64.fullmatch(rows[1])

@pytest.mark.parametrize("mutation", ["added_source", "changed_seed", "extra_bin", None])
def test_venv_seed_set_and_snapshot_never_rebaseline(tmp_path, mutation):
    root = tmp_path.resolve()
    base = put(root/"base/bin/python3.14", "synthetic interpreter", 0o755)
    venv = root/"venv"
    put(venv/"bin/python", base.read_bytes(), 0o755)
    (venv/"lib/python3.14/site-packages").mkdir(parents=True, mode=0o700)
    cfg = put(venv/"pyvenv.cfg",
              f"home = {base.parent}\ninclude-system-site-packages = false\n"
              f"version = 3.14.7\nexecutable = {base}\n")
    snapshot = init.capture_venv_seed(venv, base)
    if mutation == "added_source":
        put(venv/"lib/python3.14/site-packages/added.pth", "# inert")
    elif mutation == "changed_seed":
        cfg.write_text(cfg.read_text() + "# drift\n")
    elif mutation == "extra_bin":
        put(venv/"bin/unapproved", "inert")
    if mutation:
        with pytest.raises(init.Blocked, match="PRIVATE_INPUT_SET_DRIFT"):
            init.verify_private_snapshot(venv, snapshot)
    else:
        init.verify_private_snapshot(venv, snapshot)


@pytest.mark.parametrize("mutation", ["pid", "token", "closed", "revoked"])
def test_continuation_rejects_missing_or_wrong_live_identity(tmp_path, mutation):
    event = tmp_path.resolve()
    token = b"2"*64 + b"\n"
    approval = "1"*64
    put(event/"consumed", approval+"\n")
    put(event/"continuation", f"{os.getpid() + (1 if mutation == 'pid' else 0)}\n"
        + hashlib.sha256(token).hexdigest()+"\n")
    if mutation == "revoked":
        put(event/"revoked", "revoked")
    fd, writer = os.pipe()
    if mutation != "closed":
        os.write(writer, b"3"*64+b"\n" if mutation == "token" else token)
    os.close(writer)
    with pytest.raises(init.Blocked, match="BOOTSTRAP"):
        init.claim_bootstrap(event, approval, "synthetic-event", fd=fd)
    assert not (event/"controller-start.json").exists()
    assert (event/"consumed").exists()


@pytest.mark.parametrize("change,expected,dispatched", [
    ("alternates", "GIT_REDIRECT_OR_PARTIAL", False),
    ("config", "GIT_CONFIG_SYNTAX", False),
    ("head", "CONTROL_HEAD_DRIFT", False),
    ("missing_config", None, False),
    (None, "SYNTHETIC_CLONE_STOP", True),
])
def test_git_source_rechecked_after_intervening_preparation(tmp_path, monkeypatch,
                                                         change, expected, dispatched):
    # Exercise the real controller dispatch path with an inert synthetic
    # repository and runner: no Git, Python, Pipenv or installer child.
    base = tmp_path.resolve()
    root = base / "mfg-local-m1.synthetic"
    control = base / "control"
    event = root / "events/dependency-initialize"
    event.mkdir(parents=True, mode=0o700)
    put(event/"consumed", "synthetic consumed\n")
    fixture = put(root/"fixtures/six/workspace/py-pipenv/test_fixture.py", "# fixed\n")
    (root/"fixtures/mixed/workspace").mkdir(parents=True, mode=0o700)
    inventory = put(root/"evidence/fixtures.sha256",
                    init.digest(fixture) + "  " + str(fixture) + "\n")
    monkeypatch.setattr(init, "FIXTURE_SHA256", init.digest(inventory))
    py = put(base/"base/bin/python3.14", "inert interpreter", 0o755)
    monkeypatch.setattr(init, "BASE_SHA256", init.digest(py))
    wheel = put(root/"wheelhouse/fixture.whl", "inert wheel data")
    rows = (plan.Wheel("fixture", "1.0", wheel.name, init.digest(wheel)),)
    put(control/"tools/local_mvp_wheels_cp314_arm64.sha256", "synthetic lock")
    dotgit = control/".git"
    config = put(dotgit/"config", "[core]\n\tbare = false\n\trepositoryformatversion = 0\n")
    head_file = put(dotgit/"HEAD", "a"*40+"\n")
    (dotgit/"objects/info").mkdir(parents=True)
    (dotgit/"refs").mkdir()
    assert init.verify_local_git(control) == dotgit
    work = root/"dependency-preparation"
    index = work/"simple"
    clone = "product_local_clone_without_checkout"
    def fake_plan(*args):
        return {
            "directories_to_create_exclusively": [str(x) for x in (
                work, work/"tmp", work/"pipenv-cache", work/"unused-virtualenvs",
                work/"empty-git-template", work/"empty-git-hooks", index)],
            "files_to_create_exclusively": {str(index/"index.html"): "<html>fixed</html>"},
            "steps": [
                {"step": "preparation_probe", "argv": ["/synthetic/probe"],
                 "cwd": str(work), "env": {}},
                {"step": clone,
                 "argv": ["/usr/bin/git", "clone", "--local", "--no-hardlinks",
                          "--no-checkout", "--", str(control), str(root/"product-checkout")],
                 "cwd": str(work), "env": {}},
                {"step": "mixed_init_local_only", "argv": ["/usr/bin/git", "init"],
                 "cwd": str(work), "env": {}},
            ],
        }
    monkeypatch.setattr(init.runpy, "run_path", lambda *args: {
        "BASE_PYTHON": str(py), "parse_lock": lambda raw: rows, "build_plan": fake_plan,
    })
    calls = []
    def runner(step, *args):
        name = step["step"]
        calls.append(name)
        if name == "control_head":
            return b"a"*40 + b"\n"
        if name == "control_tree":
            return b"b"*40 + b"\n"
        if name == "control_status":
            return b""
        if name == "preparation_probe":
            if change == "alternates":
                other = base/"other-synthetic-objects"
                other.mkdir()
                put(dotgit/"objects/info/alternates", str(other)+"\n")
            elif change == "config":
                put(config, config.read_text() + "[include]\n\tpath = inert\n")
            elif change == "head":
                put(head_file, "c"*40+"\n")
            elif change == "missing_config":
                config.unlink()
            return b""
        if name == clone:
            assert step["argv"][0] == "/synthetic/git"
            # A dispatched clone is not a real successful clone; stop here
            # to demonstrate unchanged input admission and failure retention.
            raise init.Blocked("SYNTHETIC_CLONE_STOP")
        pytest.fail("unexpected child")
    grant = {"budget_seconds": 30, "expires_epoch": int(time.time())+60,
             "control_head": "a"*40, "control_tree": "b"*40,
             "git_executable": "/synthetic/git", "git_exec_path": "/synthetic/helpers"}
    error = pytest.raises(OSError) if expected is None else pytest.raises(init.Blocked, match=expected)
    with error:
        init.run_initialization(root, control, grant, event, lambda **kw: None, runner=runner)
    assert calls == ["control_head", "control_tree", "control_status", "preparation_probe"] + (
        [clone] if dispatched else [])
    assert (event/"consumed").read_text() == "synthetic consumed\n"
    assert (event/"control-identity.json").is_file()
    assert not (event/"complete.json").exists()

@pytest.mark.parametrize("change,reason", [
    ("approved_addition", None),
    ("unapproved_addition", "TOOL_DRIFT"),
    ("changed_original", "INVENTORY_EXTENSION"),
    ("missing_original", "INVENTORY_EXTENSION"),
    ("new_source", "INVENTORY_EXTENSION"),
    ("orphan_cache", "INVENTORY_EXTENSION"),
])
def test_shell_immutable_grant_stdlib_extension(bootstrap, change, reason):
    b = bootstrap
    lib = b["stdlib"]
    baseline = b["root"]/"evidence/cpython_stdlib.sha256"
    old = baseline.read_bytes()
    cache = lib/"email/__pycache__/policy.cpython-314.pyc"
    if change in {"approved_addition", "unapproved_addition"}:
        put(cache, "inert synthetic bytes; never executed")
    elif change == "changed_original":
        put(lib/"email/policy.py", "# changed")
    elif change == "missing_original":
        (lib/"email/policy.py").unlink()
    elif change == "new_source":
        put(lib/"email/new_source.py", "# not approved")
    elif change == "orphan_cache":
        put(lib/"email/__pycache__/unknown.cpython-314.pyc", "inert")
    if change != "unapproved_addition":
        b["current_stdlib"].write_text(b["listing"](lib))
        b["grant"]["cpython_stdlib_sha256"] = init.digest(b["current_stdlib"])
        b["approval"].write_text(json.dumps(b["grant"]))
    result = b["run"]()
    assert baseline.read_bytes() == old
    event = b["root"]/"events/dependency-initialize"
    if reason is None:
        assert result.returncode == 0, result.stdout + result.stderr
        assert b["marker"].is_file()
        assert (event/"consumed").is_file()
    else:
        assert result.returncode == 78, result.stdout + result.stderr
        assert "BLOCKED_INITIALIZE_"+reason in result.stderr
        assert not b["marker"].exists()
        assert not event.exists()

@pytest.mark.parametrize("change", ["new_cache", "changed_source", "missing_source",
                                    "new_source", "orphan_cache", "optimized_cache"])
def test_cpython_inventory_extension_preserves_original_bytes(change):
    src = "/fixed/lib/email/policy.py"
    old_cache = "/fixed/lib/email/__pycache__/old.cpython-314.pyc"
    old = {src: "a"*64, old_cache: "b"*64}
    current = dict(old)
    if change == "new_cache":
        current["/fixed/lib/email/__pycache__/policy.cpython-314.pyc"] = "c"*64
        init.verify_cpython_inventory_extension(old, current)
        return
    if change == "changed_source":
        current[src] = "d"*64
    elif change == "missing_source":
        del current[src]
    elif change == "new_source":
        current["/fixed/lib/email/other.py"] = "e"*64
    elif change == "orphan_cache":
        current["/fixed/lib/email/__pycache__/orphan.cpython-314.pyc"] = "f"*64
    elif change == "optimized_cache":
        current["/fixed/lib/email/__pycache__/policy.cpython-314.opt-1.pyc"] = "f"*64
    with pytest.raises(init.Blocked, match="INVENTORY_EXTENSION"):
        init.verify_cpython_inventory_extension(old, current)


@pytest.mark.parametrize("change,reason,verify_called", [
    ("empty", "SYNTHETIC_AFTER_LOCK_STOP", True),
    ("absent", "SYNTHETIC_AFTER_LOCK_STOP", True),
    ("file", "PRIVATE_INPUT_SET_DRIFT", False),
    ("nested", "PRIVATE_INPUT_SET_DRIFT", False),
    ("extra_dir", "PRIVATE_INPUT_SET_DRIFT", False),
    ("link", "PRIVATE_INPUT_LINK", False),
    ("regular", "PRIVATE_INPUT_SET_DRIFT", False),
    ("mode", "PIPENV_SRC_OUTPUT", False),
    ("seed_bytes", "PRIVATE_INPUT_SET_DRIFT", False),
    ("seed_mode", "PRIVATE_INPUT_SET_DRIFT", False),
    ("seed_removed", "PRIVATE_INPUT_SET_DRIFT", False),
    ("early", "PRIVATE_INPUT_SET_DRIFT", False),
    ("later_file", "PRIVATE_INPUT_SET_DRIFT", True),
    ("later_mode", "PIPENV_SRC_OUTPUT", True),
    ("later_removed", "PRIVATE_INPUT_SET_DRIFT", True),
])
def test_init004_pipenv_lock_empty_src_transition(tmp_path, monkeypatch,
                                                 change, reason, verify_called):
    # Actual controller orchestration, inert runner and synthetic inputs.
    # No native installer, Pipenv, Git, or candidate interpreter is executed.
    base = tmp_path.resolve()
    root = base / "mfg-local-m1.synthetic"
    control = base / "control"
    event = root / "events/dependency-initialize"
    event.mkdir(parents=True, mode=0o700)
    put(event / "consumed", "synthetic consumed\n")
    project = root / "fixtures/six/workspace/py-pipenv"
    venv = project / ".venv"
    src = venv / "src"
    fixture = put(project / "test_fixture.py", "# original\n")
    (root / "fixtures/mixed/workspace").mkdir(parents=True, mode=0o700)
    inventory = put(root / "evidence/fixtures.sha256",
                    init.digest(fixture) + "  " + str(fixture) + "\n")
    monkeypatch.setattr(init, "FIXTURE_SHA256", init.digest(inventory))
    py = put(base / "base/bin/python3.14", "inert interpreter", 0o755)
    monkeypatch.setattr(init, "BASE_SHA256", init.digest(py))
    wheel = put(root / "wheelhouse/fixture.whl", "inert wheel data")
    rows = (plan.Wheel("pytest", "1.0", wheel.name, init.digest(wheel)),)
    put(control / "tools/local_mvp_wheels_cp314_arm64.sha256", "synthetic lock")
    work = root / "dependency-preparation"
    index = work / "simple"
    def step(name, argv):
        return {"step": name, "argv": argv, "cwd": str(work), "env": {}}
    def fake_plan(*args):
        return {
            "directories_to_create_exclusively": [str(x) for x in (
                work, work/"tmp", work/"pipenv-cache", work/"unused-virtualenvs",
                work/"empty-git-template", work/"empty-git-hooks", index)],
            "files_to_create_exclusively": {
                str(index/"index.html"): "<html>fixed</html>",
                str(project/"Pipfile"): "# inert Pipfile\n"},
            "steps": [
                step("pipenv_create_copied_venv", ["/synthetic/python"]),
                step("preparation_probe", ["/synthetic/probe"]),
                step("pipenv_generate_actual_lock", ["/synthetic/pipenv", "lock"]),
                step("mixed_init_local_only", ["/usr/bin/git", "init"]),
            ],
        }
    monkeypatch.setattr(init.runpy, "run_path", lambda *args: {
        "BASE_PYTHON": str(py), "PIPENV": "/synthetic/pipenv",
        "parse_lock": lambda raw: rows, "build_plan": fake_plan,
    })
    monkeypatch.setattr(init, "verify_local_git", lambda path: path / ".git")
    calls = []
    def runner(s, *args):
        name = s["step"]
        calls.append(name)
        if name == "control_head":
            return b"a"*40 + b"\n"
        if name == "control_tree":
            return b"b"*40 + b"\n"
        if name == "control_status":
            return b""
        if name == "pipenv_create_copied_venv":
            make_observed_seed(py, venv)
            return b""
        if name == "preparation_probe":
            if change == "early":
                src.mkdir(mode=0o700)
            return b""
        if name == "pipenv_generate_actual_lock":
            lock = {"default": {"pytest": {"version": "==1.0",
                        "hashes": ["sha256:" + rows[0].sha256]}},
                    "develop": {}, "_meta": {"hash": {"sha256": "c"*64},
                        "sources": [{"url": index.as_uri(), "name": "local-wheels"}]}}
            put(project / "Pipfile.lock", json.dumps(lock))
            if change == "link":
                src.symlink_to(venv / "lib")
            elif change == "regular":
                put(src, "inert")
            elif change != "absent":
                src.mkdir(mode=0o700)
            if change == "file":
                put(src/"inert.py", "# inert")
            elif change == "nested":
                (src/"nested").mkdir(mode=0o700)
            elif change == "extra_dir":
                (venv/"other").mkdir(mode=0o700)
            elif change == "mode":
                src.chmod(0o755)
            elif change == "seed_bytes":
                (venv/"bin/python").write_bytes(b"changed")
            elif change == "seed_mode":
                (venv/"bin/python").chmod(0o600)
            elif change == "seed_removed":
                (venv/"bin/python").unlink()
            return b""
        if name == "pipenv_verify_actual_lock":
            if change == "later_file":
                put(src/"inert.py", "# inert")
            elif change == "later_mode":
                src.chmod(0o755)
            elif change == "later_removed":
                src.rmdir()
            return b""
        if name == "mixed_init_local_only":
            raise init.Blocked("SYNTHETIC_AFTER_LOCK_STOP")
        pytest.fail("unexpected child")
    grant = {"budget_seconds": 30, "expires_epoch": int(time.time())+60,
             "control_head": "a"*40, "control_tree": "b"*40,
             "git_executable": "/synthetic/git", "git_exec_path": "/synthetic/helpers"}
    with pytest.raises(init.Blocked, match=reason):
        init.run_initialization(root, control, grant, event,
                                lambda **kw: None, runner=runner)
    expected = ["control_head", "control_tree", "control_status",
                "pipenv_create_copied_venv", "preparation_probe"]
    if change != "early":
        expected += ["pipenv_generate_actual_lock"]
    if verify_called:
        expected += ["pipenv_verify_actual_lock"]
    if change in {"empty", "absent"}:
        expected += ["mixed_init_local_only"]
    assert calls == expected
    assert (event/"pipenv-lock.json").is_file() == verify_called
    assert (event/"consumed").read_text() == "synthetic consumed\n"
    assert not (event/"complete.json").exists()
