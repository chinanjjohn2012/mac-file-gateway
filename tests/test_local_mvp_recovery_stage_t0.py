"""Recovery staging T0: synthetic private old/new domains and OS probes only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from tools import local_mvp_initialize as init
from tools import local_mvp_dependency_plan as plan

ROOT = Path(__file__).resolve().parents[1]
OLD_INPUT = "8d8d9c53159335a4ffa88d4212b02c301cd23cc7b7f6e39eeeb80f4161688cdc"
OLD_FIXTURE = "cfd5b97a614d8f60a21ad6c94e7fbbce2fc3e6b0312718ccad51f0ff7a45e5e1"
OLD_GRANT = "4c2eef2d0857a62e7a7bf831e004e7b34e46ca1565a7b98b6d2999f000eabbd3"
OLD_PIPFILE_SHA = "243a3b8f226e290fdddcd8f14cd68cc1bed81dbcfd9a89287e55f993a0d53791"
PIPFILE_REL = "fixtures/six/workspace/py-pipenv/Pipfile"
# Names from the immutable ten-row original fixture manifest. Bodies are
# inert T0 stand-ins; no operator fixture or executable is run.
FIXTURE_RELS = (
    "fixtures/six/workspace/py-pipenv/test_fixture.py",
    "fixtures/six/workspace/go-project/cmd/app/main.go",
    "fixtures/mixed/workspace/py-direct/safe.txt",
    "fixtures/six/workspace/go-project/fixture_test.go",
    "fixtures/six/workspace/go-project/fixture.go",
    "fixtures/six/workspace/py-direct/src/example.py",
    "fixtures/six/workspace/go-project/go.mod",
    "fixtures/six/workspace/py-direct/test_fixture.py",
    "fixtures/six/workspace/py-direct/src/__init__.py",
    "fixtures/mixed/workspace/py-direct/test_native_overlap.py",
)


def old_pipfile(root):
    # Exact INIT-003 plan Blob df1560ef4828930f488f1d6849ff317bce425305
    # generated this before the first child, using the pinned pytest wheel.
    return (
        '[[source]]\nname = "local-wheels"\nurl = "'
        + (root / "dependency-preparation/simple").as_uri()
        + '"\nverify_ssl = false\n\n[packages]\npytest = "==9.1.1"'
        '\n\n[dev-packages]\n\n[requires]\npython_version = "3.14"\n'
    ).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(mode)
    return path


@pytest.fixture
def recovery(tmp_path):
    base = tmp_path.resolve()
    old = base / "mfg-local-m1.old"
    new = base / "mfg-local-m1.new"
    ctl = base / "control"
    probes = base / "probes"
    for p in (old, old/"evidence", old/"events", old/"fixtures",
              old/"product-source", old/"wheelhouse", old/"wheel-acquisition"):
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
    fixture_paths = [put(old/rel, ("inert fixture: " + rel + "\n").encode())
                     for rel in FIXTURE_RELS]
    fixture = old/"fixtures/six/workspace/go-project/fixture.go"
    old_f = "".join(f"{sha(p.read_bytes())}  {p}\n" for p in fixture_paths)
    # Model consumed 003 after ALL plan file writes and runtime installation,
    # not an untouched fixture root. Never copy this generated file.
    pipfile = put(old/PIPFILE_REL, old_pipfile(old))
    new_f = old_f.replace(str(old), str(new))
    old_i = (f"EVIDENCE\tPREPARATION_CANDIDATE_ONLY\nROOT\t{old}\n"
             f"CONTROL_DIRECTORY\t{ctl}\nUID\t501\n"
             f"FIXTURE_INVENTORY_SHA256\t{sha(old_f.encode())}\n")
    new_i = old_i.replace(str(old), str(new)).replace(
        sha(old_f.encode()), sha(new_f.encode()))
    put(old/"evidence/inputs-candidate.tsv", old_i)
    put(old/"evidence/fixtures.sha256", old_f)
    product = put(old/"product-source/README.md", b"inert product")
    exe = put(old/"product-source/tools/g05_ci_admission.py", b"inert executable", 0o700)
    pm = "".join(f"{sha(p.read_bytes())}  ./{p.relative_to(old/'product-source')}\n"
                 for p in (product, exe))
    put(old/"product-source/MANIFEST.sha256", pm)
    put(ctl/"tools/local_mvp_product_source.sha256", pm)
    wheel = put(old/"wheelhouse/a-1-py3-none-any.whl", b"inert wheel")
    wl = f"{sha(wheel.read_bytes())}  {wheel.name}\n"
    put(ctl/"tools/local_mvp_wheels_cp314_arm64.sha256", wl)
    src = b"inert original index\n"
    put(old/"wheel-acquisition/sources.tsv", src)
    old_grant = json.dumps({"root":str(old), "control":str(ctl),
                            "host_sha256":sha(b"SYNTHETIC-ID\n")}).encode()
    grant_sha = sha(old_grant)
    # mkdir(parents=True, mode=...) does not apply mode to intermediate parents.
    # Make the synthetic old grant directory private regardless of CI umask.
    (old/"evidence/initialization-grants").mkdir(mode=0o700)
    put(old/"evidence/initialization-grants"/grant_sha/"initialize-approval.json", old_grant)
    marker = put(old/"events/dependency-initialize/consumed", grant_sha+"\n")
    put(old/"events/dependency-initialize/04-runtime_create_copied_venv.exit.json", "{}")
    put(old/"runtime-python/bin/python", b"must not copy", 0o700)
    # Observed INIT-003 reached the installed runtime RECORD gate. These
    # are inert stand-ins for the partially initialized private runtime.
    put(old/"runtime-python/bin/pytest", b"inert generated script", 0o755)
    put(old/"runtime-python/lib/python3.14/site-packages/fixture.dist-info/RECORD", b"inert installed RECORD")
    put(old/"dependency-preparation/runtime-install-report.json", b"inert installer report")
    put(old/"events/dependency-initialize/07-runtime_offline_resolve_and_install.exit.json", b'{"returncode":0}\n')
    put(old/"dependency-preparation/private-output", b"must not copy")
    text = (ROOT/"tools/local_mvp_recovery_stage.sh").read_text()
    # Rebind only the expected digest to this synthetic old path. The
    # failing prior stage has no such pin, so the RED still executes it.
    text = text.replace(OLD_PIPFILE_SHA, sha(old_pipfile(old)))
    for name, digest in (
        ("cpython_stdlib.sha256","345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24"),
        ("cpython_stdlib.links","cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e"),
        ("pipenv_libexec.sha256","d648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329"),
        ("pipenv_libexec.links","5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d"),
        ("go_stdlib.sha256","64285e9169a955aec904700e3998c5a247a64e9644ad31f478515c15e3e87abc"),
        ("go_stdlib.links",sha(b"")),
        ("go_tools.sha256","57c865622e9c9c06e7a48f9c26470345cdac2151fd6d5630e2139b223c4c0604"),
        ("go_tools.links",sha(b"")),
    ):
        data = name.encode()
        put(old/"evidence"/name, data)
        text = text.replace(digest+" "+name,sha(data)+" "+name)
    fake_id = put(probes/"id", "#!/bin/bash\nprintf '501\\n'\n", 0o700)
    fake_uname = put(probes/"uname", "#!/bin/bash\ncase \"$1\" in -s) echo Darwin;; -m) echo arm64;; *) exit 99;; esac\n", 0o700)
    fake_sw = put(probes/"sw", "#!/bin/bash\ncase \"$1\" in -productVersion) echo 26.6.2;; -buildVersion) echo 25G83;; *) exit 99;; esac\n", 0o700)
    fake_ioreg = put(probes/"ioreg", "#!/bin/bash\nprintf '\"IOPlatformUUID\" = \"SYNTHETIC-ID\"\\n'\n", 0o700)
    fake_stat = put(probes/"stat", "#!"+sys.executable+"\n"+"""
import os, stat, sys
s=os.stat(sys.argv[-1])
m=format(stat.S_IMODE(s.st_mode),"o")
print({"%u:%Lp":f"501:{m}","%u:%Lp:%l":f"501:{m}:{s.st_nlink}"}[sys.argv[2]])
""",0o700)
    fake_plutil = put(probes/"plutil", "#!"+sys.executable+"\n"+"""
import json,sys
print(json.load(open(sys.argv[-1]))[sys.argv[2]])
""",0o700)
    replacements = {
        OLD_INPUT:sha(old_i.encode()), init.INPUT_SHA256:sha(new_i.encode()),
        OLD_FIXTURE:sha(old_f.encode()), init.FIXTURE_SHA256:sha(new_f.encode()),
        OLD_GRANT:grant_sha, init.PRODUCT_MANIFEST:sha(pm.encode()),
        init.WHEEL_SHA256:sha(wl.encode()), init.SOURCES_SHA256:sha(src),
        "PRODUCT_COUNT=441":"PRODUCT_COUNT=2", "WHEEL_COUNT=37":"WHEEL_COUNT=1",
        "/usr/bin/id":str(fake_id), "/usr/bin/uname":str(fake_uname),
        "/usr/bin/sw_vers":str(fake_sw), "/usr/sbin/ioreg":str(fake_ioreg),
        "/usr/bin/stat":str(fake_stat), "/usr/bin/plutil":str(fake_plutil),
    }
    for key, value in replacements.items():
        assert key in text, key
        text=text.replace(key,value)
    script = put(ctl/"tools/local_mvp_recovery_stage.sh",text)
    def run(dest=new):
        return subprocess.run(
            ["/bin/bash","--noprofile","--norc",str(script),"--stage-recovery-only",str(old),str(dest)],
            cwd=ctl,env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","HOME":str(base)},
            capture_output=True,text=True,timeout=30)
    return dict(old=old,new=new,ctl=ctl,run=run,marker=marker,fixture=fixture,
                wheel=wheel,product=product,new_i=new_i,new_f=new_f,pipfile=pipfile)


def old_snapshot(root):
    result = {}
    for p in root.rglob("*"):
        st = p.lstat()
        value = os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None
        result[str(p.relative_to(root))] = (st.st_mode, st.st_ino, st.st_nlink, value)
    return result


def test_recovery_copy_only_preserves_consumed_domain(recovery):
    x=recovery
    before=old_snapshot(x["old"])
    r=x["run"]()
    assert r.returncode==0, r.stdout+r.stderr
    assert "RECOVERY_CANDIDATE_STAGED_NOT_QUALIFIED" in r.stdout
    assert old_snapshot(x["old"])==before
    n=x["new"]
    assert (n/"evidence/inputs-candidate.tsv").read_text()==x["new_i"]
    assert (n/"evidence/fixtures.sha256").read_text()==x["new_f"]
    assert {str(p.relative_to(n)) for p in (n/"fixtures").rglob("*") if p.is_file()} == set(FIXTURE_RELS)
    for rel in FIXTURE_RELS:
        assert (n/rel).read_bytes()==(x["old"]/rel).read_bytes()
    assert x["pipfile"].read_bytes()==old_pipfile(x["old"])
    assert (n/"product-source/tools/g05_ci_admission.py").stat().st_mode & 0o100
    assert (n/"fixtures/six/workspace/go-project/bin").is_dir()
    assert not list((n/"events").iterdir())
    for rel in ("runtime-python","dependency-preparation","product-checkout",
                "evidence/initialization-grants","fixtures/six/workspace/py-pipenv/.venv",
                PIPFILE_REL,"fixtures/six/workspace/py-pipenv/Pipfile.lock"):
        assert not (n/rel).exists()
    again=x["run"]()
    assert again.returncode==78 and "NEW_EXISTS" in again.stderr
    assert old_snapshot(x["old"])==before


@pytest.mark.parametrize("mutation,reason", [
    ("missing_consumed", "OLD_EVENT"), ("wrong_marker", "OLD_EVENT"),
    ("wrong_fixture", "SOURCE_FILE"), ("extra_fixture", "SOURCE_SET"),
    ("missing_original", "SOURCE_FILE"),
    ("missing_pipfile", "OLD_GENERATED_PIPFILE"),
    ("wrong_pipfile_bytes", "OLD_GENERATED_PIPFILE"),
    ("new_root_pipfile", "OLD_GENERATED_PIPFILE"),
    ("wrong_pipfile_mode", "OLD_GENERATED_PIPFILE"),
    ("pipfile_symlink", "OLD_GENERATED_PIPFILE"),
    ("pipfile_hardlink", "OLD_GENERATED_PIPFILE"),
    ("wrong_pipfile_path", "OLD_GENERATED_PIPFILE"),
    ("extra_pipfile", "SOURCE_SET"),
    ("wrong_wheel", "SOURCE_FILE"), ("extra_wheel", "SOURCE_SET"),
    ("wrong_product", "SOURCE_FILE"), ("link", "SOURCE_FILE"),
    ("hardlink", "SOURCE_FILE"), ("existing_destination", "NEW_EXISTS"),
    ("wrong_destination", "FIXTURE_REBIND"), ("old_candidate", "ORIGINAL_LOCK"),
])
def test_recovery_rejects_drift_before_any_new_root(recovery, mutation, reason):
    x=recovery; n=x["new"]; dest=n
    if mutation=="missing_consumed":
        x["marker"].unlink()
    elif mutation=="wrong_marker":
        x["marker"].write_text("wrong\n")
    elif mutation=="wrong_fixture":
        x["fixture"].write_bytes(b"changed")
    elif mutation=="extra_fixture":
        put(x["old"]/"fixtures/unexpected",b"no")
    elif mutation=="missing_original":
        x["fixture"].unlink()
    elif mutation=="missing_pipfile":
        x["pipfile"].unlink()
    elif mutation=="wrong_pipfile_bytes":
        x["pipfile"].write_bytes(b"changed\n")
    elif mutation=="new_root_pipfile":
        x["pipfile"].write_bytes(old_pipfile(n))
    elif mutation=="wrong_pipfile_mode":
        x["pipfile"].chmod(0o644)
    elif mutation=="pipfile_symlink":
        target=put(x["old"]/"separate-pipfile",x["pipfile"].read_bytes())
        x["pipfile"].unlink()
        x["pipfile"].symlink_to(target)
    elif mutation=="pipfile_hardlink":
        os.link(x["pipfile"],x["old"]/"separate-pipfile")
    elif mutation=="wrong_pipfile_path":
        x["pipfile"].rename(x["pipfile"].with_name("Pipfile.other"))
    elif mutation=="extra_pipfile":
        put(x["pipfile"].with_name("Pipfile.other"),x["pipfile"].read_bytes())
    elif mutation=="wrong_wheel":
        x["wheel"].write_bytes(b"changed")
    elif mutation=="extra_wheel":
        put(x["old"]/"wheelhouse/unexpected",b"no")
    elif mutation=="wrong_product":
        x["product"].write_bytes(b"changed")
    elif mutation=="link":
        target=x["old"]/"separate"
        target.write_bytes(x["fixture"].read_bytes()); x["fixture"].unlink()
        x["fixture"].symlink_to(target)
    elif mutation=="hardlink":
        os.link(x["wheel"],x["old"]/"linked-wheel")
    elif mutation=="existing_destination":
        put(n/"keep",b"do not overwrite")
    elif mutation=="wrong_destination":
        dest=n.with_name("mfg-local-m1.unapproved")
    else:
        (x["old"]/"evidence/inputs-candidate.tsv").write_text("wrong\n")
    before=old_snapshot(x["old"])
    r=x["run"](dest)
    assert old_snapshot(x["old"])==before
    assert r.returncode==78, r.stdout+r.stderr
    assert "STATUS=BLOCKED_RECOVERY_STAGE_" + reason in r.stderr, r.stderr
    if mutation=="existing_destination":
        assert list(n.iterdir())==[n/"keep"] and (n/"keep").read_bytes()==b"do not overwrite"
    else:
        assert not n.exists() and not dest.exists()


def test_recovery_bindings_match_exact_new_initializer_and_plan():
    script=(ROOT/"tools/local_mvp_recovery_stage.sh").read_text()
    boot=(ROOT/"tools/local_mvp_initialize.sh").read_text()
    assert f"NEW_INPUT={init.INPUT_SHA256}\n" in script
    assert f"NEW_FIXTURE={init.FIXTURE_SHA256}\n" in script
    assert f"INPUT_SHA={init.INPUT_SHA256}\n" in boot
    assert init.FIXTURE_SHA256 in boot
    assert plan.INPUT_CANDIDATE_SHA256==init.INPUT_SHA256
    assert init.INPUT_SHA256!=OLD_INPUT and init.FIXTURE_SHA256!=OLD_FIXTURE
