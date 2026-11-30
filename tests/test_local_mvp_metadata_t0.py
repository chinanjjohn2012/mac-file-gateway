"""SAFE T0: synthetic OS metadata, never native candidate execution.

Only a temporary test copy replaces the literal OS probe paths. Production
has no probe override. No actual sudo, credential, network or host changes.
"""
from pathlib import Path
import shlex
import subprocess

import pytest

ENTRY = Path(__file__).parents[1] / "tools/local_mvp_acceptance.sh"


@pytest.fixture
def metadata(tmp_path):
    probes = tmp_path / "probes"
    tools = tmp_path / "tools"
    probes.mkdir()
    tools.mkdir()
    launch = tmp_path / "candidate-launched"

    def executable(path, body):
        path.write_text("#!/bin/bash\nset -eu\n" + body + "\n")
        path.chmod(0o700)

    stubs = {
        "/usr/bin/uname": 'case "$1" in -s) printf "%s\\n" "$T_PLATFORM";; -m) printf "%s\\n" "$T_ARCH";; *) exit 99;; esac',
        "/usr/bin/id": 'case "$1" in -ru) printf "%s\\n" "$T_UID";; -u) printf "%s\\n" "$T_EUID";; -Gn) printf "%s\\n" "$T_GROUPS";; *) exit 99;; esac',
        "/usr/bin/sw_vers": 'case "$1" in -productVersion) printf "26.6.2\\n";; -buildVersion) printf "25G83\\n";; *) exit 99;; esac',
        "/usr/sbin/sysctl": 'case "$2" in hw.ncpu) printf "10\\n";; hw.memsize) printf "17179869184\\n";; *) exit 99;; esac',
        "/bin/df": 'printf "%s\\n" "Filesystem 1024-blocks Used Available Capacity Mounted-on" "/dev/test 1000000 100 999900 1% /"',
    }
    source = ENTRY.read_text()
    for absolute, body in stubs.items():
        path = probes / Path(absolute).name
        executable(path, body)
        assert absolute in source
        source = source.replace(absolute, shlex.quote(str(path)))
    entry = tmp_path / "synthetic-preflight.sh"
    entry.write_text(source)
    for name in ("python3", "pipenv", "go"):
        executable(tools / name, 'printf "unexpected\\n" > "$T_LAUNCH"; exit 99')
    env = {"PATH": str(tools), "LC_ALL": "C", "T_PLATFORM": "Darwin",
           "T_ARCH": "arm64", "T_UID": "501", "T_EUID": "501",
           "T_GROUPS": "staff everyone", "T_LAUNCH": str(launch)}

    def invoke(*args, **overrides):
        result = subprocess.run(["/bin/bash", str(entry), *args],
                                env={**env, **overrides}, cwd=tmp_path,
                                capture_output=True, text=True, timeout=10)
        assert not launch.exists(), "candidate executable was started"
        return result

    return invoke, probes, tools


@pytest.mark.parametrize("groups,account", [
    ("staff everyone", "NONADMIN_CANDIDATE"),
    ("staff admin everyone", "ADMIN_NONROOT_CANDIDATE"),
    ("wheel staff", "ADMIN_NONROOT_CANDIDATE"),
    ("staff administrator", "NONADMIN_CANDIDATE"),
])
def test_metadata_nonroot_membership_not_a_gate(metadata, groups, account):
    invoke, _, _ = metadata
    result = invoke("--preflight", "--confirm-metadata-only", T_GROUPS=groups)
    assert result.returncode == 0, result.stderr + result.stdout
    for line in ("UID=501", "EFFECTIVE_UID=501", "ACCOUNT=" + account,
                 "AMBIENT_SELECTOR_PRESENT=0", "ELEVATION_MARKER_PRESENT=0",
                 "TOOL_VERSIONS=NOT_EXECUTED", "TOOL_HASHES=NOT_ATTESTED",
                 "DEDICATED_DOMAIN=NOT_ATTESTED", "NATIVE=NOT_RUN",
                 "STATUS=METADATA_COLLECTED_NOT_QUALIFIED"):
        assert line in result.stdout.splitlines()


@pytest.mark.parametrize("identity,account", [
    ({"T_UID": "0", "T_EUID": "0"}, "ROOT_INELIGIBLE"),
    ({"T_EUID": "0"}, "ROOT_INELIGIBLE"),
    ({"T_UID": "0"}, "ROOT_INELIGIBLE"),
    ({"T_EUID": "502"}, "UID_MISMATCH_INELIGIBLE"),
])
def test_metadata_rejects_root_or_mismatched_identity(metadata, identity, account):
    invoke, _, _ = metadata
    result = invoke("--preflight", "--confirm-metadata-only", T_GROUPS="staff admin", **identity)
    assert result.returncode == 78
    assert "ACCOUNT=" + account in result.stdout.splitlines()
    assert "STATUS=BLOCKED_METADATA_REQUIREMENTS" in result.stdout
    assert "TOOL_CANDIDATE" not in result.stdout


@pytest.mark.parametrize("marker", ["SUDO_UID", "SUDO_GID", "SUDO_USER", "SUDO_COMMAND"])
def test_metadata_elevation_markers_refuse_without_values(metadata, marker):
    invoke, _, _ = metadata
    result = invoke("--preflight", "--confirm-metadata-only",
                    T_GROUPS="staff admin", **{marker: "SYNTHETIC_NOT_SECRET_VALUE"})
    assert result.returncode == 78
    assert "ELEVATION_MARKER_PRESENT=1" in result.stdout
    assert "SYNTHETIC_NOT_SECRET_VALUE" not in result.stdout + result.stderr


@pytest.mark.parametrize("selector", ["SSH_AUTH_SOCK", "PYTHONPATH", "GOFLAGS", "GIT_CONFIG_GLOBAL", "HTTPS_PROXY"])
def test_admin_ambient_selector_remains_a_gate(metadata, selector):
    invoke, _, _ = metadata
    result = invoke("--preflight", "--confirm-metadata-only",
                    T_GROUPS="staff admin", **{selector: "SYNTHETIC_NOT_SECRET_VALUE"})
    assert result.returncode == 78
    assert "ACCOUNT=ADMIN_NONROOT_CANDIDATE" in result.stdout
    assert "AMBIENT_SELECTOR_PRESENT=1" in result.stdout
    assert "SYNTHETIC_NOT_SECRET_VALUE" not in result.stdout + result.stderr


def test_admin_missing_executable_remains_a_gate(metadata):
    invoke, _, tools = metadata
    (tools / "pipenv").unlink()
    result = invoke("--preflight", "--confirm-metadata-only", T_GROUPS="staff admin")
    assert result.returncode == 78
    assert "TOOL_CANDIDATE_pipenv=UNAVAILABLE" in result.stdout


@pytest.mark.parametrize("override", [{"T_UID": ""}, {"T_EUID": "not-numeric"}, {"T_GROUPS": ""}])
def test_invalid_metadata_refuses(metadata, override):
    invoke, _, _ = metadata
    result = invoke("--preflight", "--confirm-metadata-only", **override)
    assert result.returncode == 78
    assert "STATUS=BLOCKED_METADATA_PROBE" in result.stdout


@pytest.mark.parametrize("probe,body", [("id", "exit 1"), ("df", "exit 1"), ("df", "exit 0")])
def test_failed_or_empty_probe_refuses(metadata, probe, body):
    invoke, probes, _ = metadata
    (probes / probe).write_text("#!/bin/bash\n" + body + "\n")
    result = invoke("--preflight", "--confirm-metadata-only")
    assert result.returncode == 78
    assert "STATUS=BLOCKED_METADATA_PROBE" in result.stdout


def test_consent_and_platform_still_required(metadata):
    invoke, _, _ = metadata
    for args in [("--preflight",), ("--preflight", "--wrong"), ("--preflight", "--confirm-metadata-only", "extra")]:
        assert invoke(*args).returncode == 78
    result = invoke("--preflight", "--confirm-metadata-only", T_PLATFORM="Linux")
    assert result.returncode == 78
    assert "STATUS=BLOCKED_UNSUPPORTED_PLATFORM" in result.stdout


def test_actual_entry_plan_and_run_still_nonoperative(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    plan = subprocess.run(["/bin/bash", str(ENTRY), "--plan"], env=env,
                          cwd=tmp_path, capture_output=True, text=True, timeout=10)
    assert plan.returncode == 0
    assert "rev1.2" in plan.stdout
    assert "Design Amendment Blob: 5c405c77e49d96ca778dcebea1831e1a2eda9011" in plan.stdout
    assert "Design Parent Blob: 3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0" in plan.stdout
    for args in [(), ("--run",)]:
        result = subprocess.run(["/bin/bash", str(ENTRY), *args], env=env,
                                cwd=tmp_path, capture_output=True, text=True, timeout=10)
        assert result.returncode == 78
        assert "LOCAL_NATIVE_NOT_AUTHORIZED" in result.stderr
        assert "TOOL_CANDIDATE" not in result.stdout
