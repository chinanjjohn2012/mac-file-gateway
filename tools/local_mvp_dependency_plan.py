"""LOCAL-M1 dependency preparation plan, not a native or installer entrypoint.

No network, subprocess, product import or execution grant. The wheel-acquisition
shell stages bytes independently. A reviewed first-foreign preparation controller
must verify real sources, execution identity, actual resource scope and approval
before applying any of the candidate commands described here.
"""
from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
import re
from typing import NamedTuple

LOCK_SHA256 = "dc69c1a55949deb977175db56c7d1758c9d6d5b69167d79ac7a510cddd09364a"
LOCK_PATH = Path(__file__).with_name("local_mvp_wheels_cp314_arm64.sha256")
PRODUCT_HEAD = "6b984e5a7ffb6dc80c96bb33841465503ad6b584"
INPUT_CANDIDATE_SHA256 = "d0e7078e07e6e8b3b673eff238382d29e506d0d46fa965d0e0135093bfd1a075"
BASE_PYTHON = "/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/bin/python3.14"
PIPENV = "/opt/homebrew/Cellar/pipenv/2026.7.1/libexec/bin/pipenv"
GO = "/usr/local/go/bin/go"
GIT = "/usr/bin/git"
PIP_BOOTSTRAP = "pip-26.3-py3-none-any.whl"
_PIPENV_NAMES = frozenset({"pytest", "iniconfig", "packaging", "pluggy", "pygments"})
_LINE = re.compile(r"([0-9a-f]{64})  ([a-z0-9_]+)-([0-9][0-9.]*)-(py3-none-any|cp314-cp314-macosx_11_0_arm64|cp311-abi3-macosx_11_0_arm64)\.whl")
_PIP_FROM_WHEEL = (
    "import sys,runpy; sys.path.insert(0,sys.argv.pop(1)); "
    "sys.argv[0]='pip'; runpy.run_module('pip',run_name='__main__')"
)
# Run only after qualified installation. The actual selected interpreter must
# have a real copied executable and its own prefix, not a base-Python symlink.
_PREFIX_PROBE = (
    "import sys; from pathlib import Path; "
    "p=Path(sys.argv[1]); e=p/'bin/python'; "
    "assert sys.version_info[:2]==(3,14) and Path(sys.prefix)==p "
    "and Path(sys.base_prefix)!=p and not e.is_symlink() "
    "and Path(sys.executable).resolve()==e; "
    "print('VENV_PREFIX_CANDIDATE_OK')"
)


class Wheel(NamedTuple):
    name: str
    version: str
    filename: str
    sha256: str


def parse_lock(raw: bytes) -> tuple[Wheel, ...]:
    if hashlib.sha256(raw).hexdigest() != LOCK_SHA256:
        raise ValueError("wheel lock digest differs from pinned candidate")
    rows = []
    for line in raw.decode("ascii").splitlines():
        match = _LINE.fullmatch(line)
        if not match:
            raise ValueError("invalid wheel lock entry")
        digest, distribution, version, _ = match.groups()
        rows.append(Wheel(distribution.replace("_", "-"), version,
                          line.split("  ", 1)[1], digest))
    if (len(rows) != 37 or len({w.name for w in rows}) != 37
            or len({w.filename for w in rows}) != 37
            or sum(w.filename == PIP_BOOTSTRAP for w in rows) != 1):
        raise ValueError("invalid exact wheel set")
    return tuple(rows)


def requirements(rows: tuple[Wheel, ...]) -> str:
    return "".join(f"{w.name}=={w.version} --hash=sha256:{w.sha256}\n"
                   for w in sorted(rows))


def _absolute(value: str) -> Path:
    # The preparation plan deliberately accepts only ordinary ASCII path
    # components, not option text or shell syntax. No path lookup here.
    if (type(value) is not str or not re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
            or any(p in {"", ".", ".."} for p in value[1:].split("/"))):
        raise ValueError("noncanonical plan path")
    return Path(value)


def _step(name, argv, cwd, env):
    return {"step": name, "argv": [str(x) for x in argv], "cwd": str(cwd),
            "env": dict(env), "execution_status": "NOT_RUN"}


def build_plan(root: str, control: str, raw_lock: bytes) -> dict:
    """Build exact proposed preparation commands and files; never apply them.

    The controller must bind actual root and input-candidate identities, source
    snapshots, artifact bytes, base runtime/seed and native Git/Pipenv inputs.
    A generated command plan is not proof that a resolver succeeds or a venv
    selects the intended interpreter.
    """
    base, ctl = _absolute(root), _absolute(control)
    if (not re.fullmatch(r"mfg-local-m1\.[A-Za-z0-9]+", base.name)
            or ctl == base or ctl.is_relative_to(base) or base.is_relative_to(ctl)):
        raise ValueError("wrong preparation domain")
    rows = parse_lock(raw_lock)
    runtime = tuple(w for w in rows if w.name != "pip")
    pipenv_rows = tuple(w for w in rows if w.name in _PIPENV_NAMES or w.name == "pip")
    if len(runtime) != 36 or len(pipenv_rows) != 6:
        raise ValueError("unexpected selected distribution set")

    wheelhouse = base / "wheelhouse"
    work = base / "dependency-preparation"
    runtime_env = base / "runtime-python"
    fixtures = base / "fixtures"
    project = fixtures / "six/workspace/py-pipenv"
    pipenv_env = project / ".venv"
    mixed = fixtures / "mixed/workspace"
    index = work / "simple"
    empty = work / "empty-git-template"
    hooks = work / "empty-git-hooks"
    product = base / "product-checkout"
    bootstrap = wheelhouse / PIP_BOOTSTRAP
    # A clean PREPARATION environment, not the L04-A product env.
    # HOME remains actual selected account home when executing; its value is
    # separately attested by the controller. Installer cache/config disabled.
    install_env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C",
        "TMPDIR": str(work / "tmp"), "PIP_CONFIG_FILE": "/dev/null",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_CACHE_DIR": "1",
        "PIP_NO_INDEX": "1", "PIP_FIND_LINKS": str(wheelhouse),
        "PIP_NO_INPUT": "1",
    }
    git_env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    pipenv_lock_env = {**install_env, "PIPENV_PIPFILE": str(project / "Pipfile"),
                       "PIPENV_PYTHON": str(pipenv_env / "bin/python"),
                       "PIPENV_IGNORE_VIRTUALENVS": "1",
                       "PIPENV_VENV_IN_PROJECT": "1",
                       "PIPENV_DONT_LOAD_ENV": "1", "PIPENV_NOSPIN": "1",
                       "PIPENV_CACHE_DIR": str(work / "pipenv-cache"),
                       "WORKON_HOME": str(work / "unused-virtualenvs")}
    files = {
        str(work / "runtime-requirements.txt"): requirements(runtime + tuple(w for w in rows if w.name == "pip")),
        str(work / "pipenv-requirements.txt"): requirements(pipenv_rows),
    }
    pytest = next(w for w in rows if w.name == "pytest")
    files[str(project / "Pipfile")] = (
        '[[source]]\nname = "local-wheels"\nurl = "' + index.as_uri() +
        '"\nverify_ssl = false\n\n[packages]\npytest = "==' + pytest.version +
        '"\n\n[dev-packages]\n\n[requires]\npython_version = "3.14"\n'
    )
    # A static file:// PEP 503 candidate index. No external index in this
    # preparation plan, and no generated or invented Pipfile.lock.
    files[str(index / "index.html")] = "<!doctype html>\n" + "".join(
        f'<a href="{w.name}/">{w.name}</a>\n' for w in sorted(rows))
    for w in rows:
        uri = (wheelhouse / w.filename).as_uri() + "#sha256=" + w.sha256
        files[str(index / w.name / "index.html")] = (
            f'<!doctype html>\n<a href="{html.escape(uri, quote=True)}">{w.filename}</a>\n')
    steps = []
    for label, target, req in (
        ("runtime", runtime_env, work / "runtime-requirements.txt"),
        ("pipenv", pipenv_env, work / "pipenv-requirements.txt"),
    ):
        py = target / "bin/python"
        steps.append(_step(label + "_create_copied_venv",
            [BASE_PYTHON, "-I", "-S", "-B", "-m", "venv", "--without-pip", "--copies", target],
            work, install_env))
        pre = _step(label + "_copied_prefix_before_install",
            [py, "-I", "-S", "-B", "-c", _PREFIX_PROBE, target], work, install_env)
        pre["required_gate"] = "COPIED_VENV_EXECUTABLE_AND_CFG_ATTESTED_BEFORE_LAUNCH"
        steps.append(pre)
        steps.append(_step(label + "_offline_resolve_and_install",
            [py, "-I", "-S", "-B", "-c", _PIP_FROM_WHEEL, bootstrap,
             "--isolated", "--disable-pip-version-check", "--no-cache-dir", "--no-input",
             "install", "--no-index", "--find-links", wheelhouse, "--only-binary=:all:",
             "--ignore-installed", "--require-hashes", "--no-compile", "--prefix", target,
             "--report", work / (label + "-install-report.json"), "-r", req], work, install_env))
        # Site activation here is deliberate, after separate installed-file,
        # startup-hook and selected-input verification. Not the bootstrap.
        probe = _step(label + "_prefix_probe",
            [py, "-I", "-B", "-c", _PREFIX_PROBE, target], work, install_env)
        probe["required_gate"] = "ACTUAL_INSTALLED_FILES_AND_STARTUP_HOOKS_ATTESTED"
        steps.append(probe)
        steps.append(_step(label + "_dependency_check",
            [py, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "check"],
            work, install_env))
    steps.append(_step("pipenv_generate_actual_lock",
        [PIPENV, "lock"], project, pipenv_lock_env))
    # No remote contact; an actual, qualified lock must be generated and
    # compared to the installed closure. No product-side environment override.
    git_prefix = [GIT, "-c", f"core.hooksPath={hooks}",
                  "-c", f"init.templateDir={empty}"]
    steps.extend((
        _step("product_local_clone_without_checkout",
              [*git_prefix, "clone", "--local", "--no-hardlinks", "--no-checkout",
               "--template=" + str(empty), "--", ctl, product], work, git_env),
        _step("product_exact_checkout",
              [*git_prefix, "-C", product, "switch", "--detach", PRODUCT_HEAD],
              work, git_env),
        _step("mixed_init_local_only",
              [*git_prefix, "-C", mixed, "init", "--template=" + str(empty)],
              work, git_env),
        _step("mixed_stage_synthetic_initial_file",
              [*git_prefix, "-C", mixed, "add", "--", "py-direct/safe.txt"],
              work, git_env),
    ))
    return {
        "status": "PREPARATION_PLAN_NOT_AUTHORIZED_TO_EXECUTE",
        "wheel_lock_sha256": LOCK_SHA256,
        "input_candidate_sha256": INPUT_CANDIDATE_SHA256,
        "product_head": PRODUCT_HEAD,
        "root": str(base), "control_checkout": str(ctl),
        "directories_to_create_exclusively": [str(p) for p in
            (work, work / "tmp", work / "pipenv-cache", work / "unused-virtualenvs",
             empty, hooks, index, *(index / w.name for w in rows))],
        "files_to_create_exclusively": files,
        "steps": steps,
        "selected_tools_candidate": {
            "python": str(runtime_env / "bin/python"), "pipenv": PIPENV, "go": GO,
        },
        "first_foreign_preparation_qualified": False,
        "apply_mode": "ABSENT",
        "required_before_each_step": [
            "QUALIFIED_EXACT_PREPARATION_EXECUTION_AND_BOUND_ACTUAL_APPROVAL",
            "RECHECK_PRIVATE_ROOT_AND_SELECTED_INPUTS",
            "NO_UNKNOWN_SOURCE_OR_PREVIOUS_UNCERTAIN_EVENT",
        ],
        "required_before_each_install": [
            "COPIED_VENV_PATH_AND_PREFIX_ATTESTED_WITHOUT_SITE",
            "PIP_BOOTSTRAP_AND_COMPLETE_LOCKED_WHEEL_BYTES_ATTESTED",
        ],
        "required_before_git": [
            "ACTUAL_LOCAL_GIT_BINARY_HELPERS_CONFIG_AND_SOURCE_CHECKOUT_ATTESTED",
            "NO_REMOTE_OR_REAL_PROJECT_INTERACTION",
        ],
        "installed_record_and_hook_verification": "REQUIRED_BEFORE_SITE_ACTIVATION",
        "actual_pipenv_lock": "NOT_GENERATED",
        "actual_pipenv_selected_site": "NOT_ATTESTED",
        "actual_product_and_control_git_identity": "NOT_ATTESTED",
        "actual_mixed_git_selection": "NOT_ATTESTED",
        "native": "NOT_RUN",
    }


def main(argv=None):
    # No install/apply/fetch option. Do not invoke the plan tool on a real
    # candidate interpreter until first-foreign preparation qualification.
    import sys
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3 or args[0] != "--plan":
        print("BLOCKED: PREPARATION_EXECUTION_NOT_QUALIFIED", file=sys.stderr)
        return 78
    try:
        plan = build_plan(args[1], args[2], LOCK_PATH.read_bytes())
    except (OSError, ValueError):
        print("BLOCKED: PREPARATION_PLAN_INPUT", file=sys.stderr)
        return 78
    print(json.dumps(plan, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
