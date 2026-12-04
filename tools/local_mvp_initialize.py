"""Actual LOCAL-M1 offline initialization candidate, NOT a native harness.

Only the separately reviewed OS bootstrap may enter main, after first-foreign
qualification and an exact Owner approval. No grant generator, no fallback,
no network acquisition, no product import or native command in this module.
The approval digest is supplied independently by the local trusted operator;
a matching file alone is not proof of the approval's provenance.
"""
from __future__ import annotations

import base64
import configparser
import csv
import hashlib
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import select
import shutil
import stat
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit
import zipfile

BASE_SHA256 = "87d4df53fd91304be5bac391fb204643c36b7df2023c04a0953bcbc7d4fdf634"
CA_FILE = Path("/opt/homebrew/etc/ca-certificates/cert.pem")
CA_SHA256 = "2907fa07d144ade2c5afb3abaad65610ff9e88e31bb576bcb0b09ebff3b8295a"
CA_ALIASES = (
    Path("/opt/homebrew/lib/python3.14/site-packages/certifi/cacert.pem"),
    Path("/opt/homebrew/Cellar/certifi/2026.7.22/lib/python3.14/site-packages/certifi/cacert.pem"),
)
PIPENV_INTERPRETER = Path("/opt/homebrew/Cellar/pipenv/2026.7.1/libexec/bin/python")
BASE_PYTHON = Path("/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/bin/python3.14")
APPROVAL_NAME = "initialize-approval.json"
SELECTED_NAME = "initialize-selected.sha256"
EVENT_NAME = "dependency-initialize"
INPUT_SHA256 = "479505f98ee2d2da6f6c7986c40b64b5eecc19096bbe7273512f413d6876366a"
WHEEL_SHA256 = "dc69c1a55949deb977175db56c7d1758c9d6d5b69167d79ac7a510cddd09364a"
SOURCES_SHA256 = "7dfc31384b0522545974539003669f5680533e0bcec07a6f0d74446efc5e0846"
PRODUCT_HEAD = "6b984e5a7ffb6dc80c96bb33841465503ad6b584"
PRODUCT_TREE = "bcd0340ac4903012c8f6caa5026954342142e3c8"
PRODUCT_MANIFEST = "64455ca2d9bedfd42db4f47aa5ed0a4a63a5b3612fea6d3e4bad169617dc18cf"
DESIGN = "5c405c77e49d96ca778dcebea1831e1a2eda9011"
PARENT = "3aabbb1488c8d2aa5d0e7d2e19b579d63388dfd0"
PYTEST_NAMES = {"pytest", "packaging", "iniconfig", "pluggy", "pygments", "pip"}
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
MAX_SECONDS = 1800
FIXTURE_SHA256 = "b964754a0bd6935279b417f5ad7ae0d9a0940ad1aa0175913ee315d5ec9b54a4"
PIPENV_ROOT = PIPENV_INTERPRETER.parent.parent
INVENTORIES = (
    ("cpython_stdlib", BASE_PYTHON.parent.parent / "lib/python3.14",
     "345297502ac3320c6d2e5262348a78634bc2ef02a0fa83c57e065cfd68fb0f24",
     "cb6510452a78b7f589cb3a1b04265002e460971c8293683b2603819e53d8d27e"),
    ("pipenv_libexec", PIPENV_ROOT,
     "d648d73b5185c0244b5414854e8ec9267d51baac53e39b08fb55d55a1d87a329",
     "5662ff9536d98ad21ebe89a5190b1367b3fa07bd6b890763f5a810b04eff037d"),
)


class Blocked(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def physical(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "PATH_NOT_PHYSICAL")
    return path


def regular(path, *, private=False):
    path = physical(path)
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode), "FILE_IDENTITY")
    if private:
        # Venv/pip may preserve 0755/0644 inside the private 0700 root.
        # Require owner and no external write, not an artificial 0600 tool mode.
        require(st.st_uid == os.geteuid() and st.st_nlink == 1
                and not st.st_mode & 0o022, "PRIVATE_FILE")
    return path


def directory(path, *, private=True):
    path = physical(path)
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode), "DIRECTORY_IDENTITY")
    if private:
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o022,
                "PRIVATE_DIRECTORY")
    return path


def digest(path):
    path = regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exact(path, expected):
    require(HEX64.fullmatch(expected) and digest(path) == expected, "INPUT_DRIFT")


def verify_observed_aliases(hashes):
    """Revalidate the exact supplemented data source and interpreter.

    The separately reviewed selected lock must include the CA file. A
    previously observed first-hop link alone is not a resolved identity.
    """
    require(hashes.get(str(CA_FILE)) == CA_SHA256, "CA_SELECTED")
    exact(CA_FILE, CA_SHA256)
    require(all(p.resolve(strict=True) == CA_FILE for p in CA_ALIASES), "CA_ALIAS")
    require(PIPENV_INTERPRETER.resolve(strict=True) == BASE_PYTHON, "PIPENV_INTERPRETER")
    exact(BASE_PYTHON, BASE_SHA256)


def write_new(path, value):
    """Exclusive, durable file under an existing private physical parent."""
    path = Path(path)
    directory(path.parent)
    data = value if isinstance(value, bytes) else value.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def record(path, value):
    write_new(path, json.dumps(value, sort_keys=True) + "\n")


def file_set(root):
    """Exact regular files in a synthetic/installed directory, no link traversal."""
    directory(root)
    result = set()
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            directory(Path(folder) / name)
        for name in files:
            p = regular(Path(folder) / name, private=True)
            result.add(p.relative_to(root).as_posix())
    return result


def scan_shape(root, *, private=False, excluded=()):
    """Only the bounded known input root; never follow a directory symlink."""
    root = directory(root, private=private)
    files, dirs, links = set(), set(), set()
    excluded = set(excluded)

    def walk_error(exc):
        raise exc

    for folder, names, leaves in os.walk(root, followlinks=False, onerror=walk_error):
        for name in names[:] + leaves:
            path = Path(folder) / name
            kind = path.lstat().st_mode
            if path in excluded:
                directory(path, private=private)
                require(name in names, "EXCLUDED_DIRECTORY")
                names.remove(name)
            elif stat.S_ISLNK(kind):
                links.add(path)
                if name in names:
                    names.remove(name)
            elif stat.S_ISDIR(kind):
                dirs.add(directory(path, private=private))
            elif stat.S_ISREG(kind):
                files.add(regular(path, private=private))
            else:
                raise Blocked("INVENTORY_SPECIAL_INPUT")
    return files, dirs, links


def verify_inventory_shape(root, expected_files, expected_links, expected_dirs=None):
    files, dirs, links = scan_shape(root)
    require(files == set(expected_files) and links == set(expected_links)
            and (expected_dirs is None or dirs == set(expected_dirs)), "INVENTORY_SET_DRIFT")
    return dirs


def private_snapshot(root):
    files, dirs, links = scan_shape(root, private=True)
    require(not links, "PRIVATE_INPUT_LINK")
    return ({p: file_stamp(p) for p in files}, dirs)


def verify_private_snapshot(root, expected):
    require(private_snapshot(root) == expected, "PRIVATE_INPUT_SET_DRIFT")

def admit_pipenv_lock_src(venv, expected):
    """Account for Pipenv's optional empty src output, never rebaseline files."""
    src = venv / "src"
    files, dirs = expected
    require(src not in files and src not in dirs, "PIPENV_SRC_PREEXISTING")
    observed = private_snapshot(venv)
    if observed == expected:
        return expected
    expanded = (files, dirs | {src})
    require(observed == expanded, "PRIVATE_INPUT_SET_DRIFT")
    require(stat.S_IMODE(directory(src).lstat().st_mode) == 0o700
            and not any(src.iterdir()), "PIPENV_SRC_OUTPUT")
    verify_private_snapshot(venv, expanded)
    return expanded


def claim_bootstrap(event, approval_sha, run_id, *, fd=9):
    """A persistent consumed-only event is never an executable continuation.

    Only the live exec-replacing shell supplies the single-use anonymous
    pipe token. Its digest and exec PID are durable, but the token is not
    stored on disk or passed as argv/environment. This is a trusted-operator
    crash/replay boundary, not protection from an adversarial same UID.
    """
    try:
        require(set(event.iterdir()) == {event/"consumed", event/"continuation"}
                and regular(event/"consumed", private=True).read_text() == approval_sha + "\n",
                "BOOTSTRAP_CONSUMED_STATE")
        identity = regular(event/"continuation", private=True).read_text().splitlines()
        require(len(identity) == 2 and identity[0] == str(os.getpid())
                and HEX64.fullmatch(identity[1]), "BOOTSTRAP_CONTINUATION_ID")
        require(stat.S_ISFIFO(os.fstat(fd).st_mode), "BOOTSTRAP_CONTINUATION_PIPE")
        os.set_blocking(fd, False)
        payload = bytearray()
        deadline = time.monotonic() + 2
        while len(payload) <= 65:
            left = deadline - time.monotonic()
            require(left > 0 and select.select([fd], [], [], left)[0],
                    "BOOTSTRAP_CONTINUATION_TIMEOUT")
            chunk = os.read(fd, 66-len(payload))
            if not chunk:
                break
            payload.extend(chunk)
        require(re.fullmatch(rb"[0-9a-f]{64}\n", payload) is not None
                and hmac.compare_digest(hashlib.sha256(payload).hexdigest(), identity[1]),
                "BOOTSTRAP_CONTINUATION_TOKEN")
        record(event / "controller-start.json", {
            "approval_sha256": approval_sha, "scope": "LOCAL_M1_PRIVATE_OFFLINE_INITIALIZATION",
            "run_id": run_id, "native": "NOT_RUN"})
    except OSError as exc:
        raise Blocked("BOOTSTRAP_CONTINUATION_IO") from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def parse_hashes(path):
    result = {}
    for row in regular(path).read_text(encoding="utf-8").splitlines():
        sha, sep, name = row.partition("  ")
        require(sep and HEX64.fullmatch(sha) and name and name not in result,
                "HASH_LIST")
        result[name] = sha
    require(result, "EMPTY_HASH_LIST")
    return result


def verify_cpython_inventory_extension(baseline, current):
    """Strictly additive cache shape, not bytecode provenance qualification.

    Every current byte must already be independently reviewed and bound to
    the external grant digest. This check never accepts arbitrary live files.
    """
    require(baseline and all(current.get(p) == sha for p, sha in baseline.items()),
            "INVENTORY_EXTENSION")
    for path in current.keys() - baseline.keys():
        m = re.fullmatch(r"(.+)/__pycache__/([A-Za-z_][A-Za-z0-9_]*)\.cpython-314\.pyc",
                         path)
        require(m is not None and f"{m.group(1)}/{m.group(2)}.py" in baseline,
                "INVENTORY_EXTENSION")


def relative(name):
    p = PurePosixPath(name)
    require(not p.is_absolute() and p.as_posix() == name
            and all(x not in {"", ".", ".."} for x in name.split("/"))
            and "\\" not in name, "ARCHIVE_PATH")
    return p


def installed_path(site, venv, name):
    # Wheel RECORD paths are relative to site; generated console scripts may
    # use ../ to reach bin. Resolve only after establishing the lexical target.
    p = PurePosixPath(name)
    require(not p.is_absolute() and "\\" not in name
            and all(x not in {"", "."} for x in name.split("/")), "RECORD_PATH")
    if ".." in p.parts:
        require(re.fullmatch(r"\.\./\.\./\.\./bin/[A-Za-z0-9_.-]+", name),
                "RECORD_PATH")
    else:
        relative(name)
    target = Path(os.path.abspath(site / name))
    require(target.is_relative_to(venv), "RECORD_OUTSIDE_VENV")
    return regular(target, private=True)


def read_wheel(path):
    """Read the pinned archive as data, with no imports or extraction."""
    with zipfile.ZipFile(regular(path, private=True)) as z:
        entries = {}
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename
            relative(name)
            require(name not in entries and not stat.S_ISLNK(info.external_attr >> 16)
                    and ".data/" not in name and not name.endswith(".pth"),
                    "UNEXPECTED_WHEEL_MEMBER")
            entries[name] = z.read(info)
    recs = [n for n in entries if n.endswith(".dist-info/RECORD")]
    require(len(recs) == 1, "ARCHIVE_RECORD")
    rec = recs[0]
    expected = {}
    for row in csv.reader(io.StringIO(entries[rec].decode("utf-8"))):
        require(len(row) == 3 and row[0] in entries and row[0] not in expected,
                "ARCHIVE_RECORD_ROW")
        name, sha, size = row
        if name == rec:
            require(not sha and not size, "ARCHIVE_RECORD_SELF")
        else:
            b = entries[name]
            require(sha == encoded_hash(b) and size == str(len(b)), "ARCHIVE_RECORD_HASH")
        expected[name] = True
    require(set(expected) == set(entries), "ARCHIVE_RECORD_SET")
    scripts = {}
    ep = rec.rsplit("/", 1)[0] + "/entry_points.txt"
    if ep in entries:
        c = configparser.ConfigParser(interpolation=None)
        c.optionxform = str
        c.read_string(entries[ep].decode("utf-8"))
        for group in ("console_scripts", "gui_scripts"):
            if c.has_section(group):
                for name, value in c.items(group):
                    require(re.fullmatch(r"[A-Za-z0-9_.-]+", name) and name not in scripts,
                            "WHEEL_SCRIPT_NAME")
                    m = re.fullmatch(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*):"
                                     r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                                     r"(?:\s*\[[A-Za-z0-9_, -]+\])?", value.strip())
                    require(m is not None, "WHEEL_SCRIPT_ENTRYPOINT")
                    scripts[name] = m.groups()
    if "pip" in scripts:
        # Pinned pip 26.3 on CPython 3.14, ENSUREPIP_OPTIONS absent.
        for name in list(scripts):
            if name != "pip" and re.fullmatch(r"pip\d+(?:\.\d+)?", name):
                del scripts[name]
        scripts["pip3"] = scripts["pip"]
        scripts["pip3.14"] = scripts["pip"]
    return entries, rec, scripts


def expected_console_script(venv, entry):
    """Pinned pip 26.3 POSIX wrapper; INIT-003 actual RECORD-bound samples."""
    module, func = entry
    template = (
        "import sys\n"
        "from %(module)s import %(import_name)s\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
        "    sys.exit(%(func)s())\n"
    )
    return ("#!" + str(venv / "bin/python") + "\n" + template % {
        "module": module, "import_name": func.split(".")[0], "func": func}).encode("utf-8")


def encoded_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(
        hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


def verify_wheelhouse(wheelhouse, rows):
    directory(wheelhouse)
    require(file_set(wheelhouse) == {w.filename for w in rows}, "WHEEL_SET")
    for w in rows:
        exact(wheelhouse / w.filename, w.sha256)


def verify_venv(venv, base_python, *, empty=False):
    directory(venv)
    directory(venv / "bin")
    p = regular(venv / "bin/python", private=True)
    require(os.access(p, os.X_OK) and digest(p) == digest(base_python), "COPIED_PYTHON")
    cfg = {}
    for line in regular(venv / "pyvenv.cfg", private=True).read_text().splitlines():
        key, sep, value = line.partition(" = ")
        require(sep and key not in cfg, "VENV_CFG")
        cfg[key] = value
    require(cfg.get("include-system-site-packages") == "false"
            and cfg.get("version") == "3.14.7"
            and Path(cfg.get("home", "/")).resolve(strict=True) == base_python.parent
            and Path(cfg.get("executable", "/")).resolve(strict=True) == base_python,
            "VENV_CFG_IDENTITY")
    site = directory(venv / "lib/python3.14/site-packages")
    if empty:
        require(not list(site.iterdir()), "VENV_SEED_NOT_EMPTY")
    return site


def verify_installed(venv, site, wheelhouse, rows, *, record_paths=None):
    """Verify installed importable bytes against actual archives and RECORD.

    Generated files are limited to known installer metadata and entry points.
    This is a source/record closure, not an exhaustive dynamic loading proof.
    """
    expected = set()
    all_records = set()
    for w in rows:
        archive = wheelhouse / w.filename
        exact(archive, w.sha256)
        entries, rec, scripts = read_wheel(archive)
        allowed_meta = {rec.rsplit("/", 1)[0] + "/" + n
                        for n in ("INSTALLER", "REQUESTED")}
        for name, content in entries.items():
            if name == rec:
                continue
            p = regular(site / name, private=True)
            require(p.read_bytes() == content, "INSTALLED_ARCHIVE_BYTES")
        recorded = set()
        recorded_scripts = set()
        for row in csv.reader(io.StringIO(regular(site / rec, private=True).read_text())):
            require(len(row) == 3, "INSTALLED_RECORD_ROW")
            name, sha, size = row
            p = installed_path(site, venv, name)
            require(p not in all_records, "INSTALLED_RECORD_DUPLICATE")
            all_records.add(p)
            if p == site / rec:
                require(not sha and not size, "INSTALLED_RECORD_SELF")
            else:
                b = p.read_bytes()
                require(sha == encoded_hash(b) and size == str(len(b)), "INSTALLED_RECORD_HASH")
            if p.is_relative_to(site):
                rel = p.relative_to(site).as_posix()
                require(rel in entries or rel in allowed_meta, "UNEXPECTED_INSTALLED_FILE")
                if rel in allowed_meta:
                    require(p.read_bytes() == (b"pip\n" if rel.endswith("/INSTALLER") else b""),
                            "INSTALLER_METADATA")
                recorded.add(rel)
            else:
                require(p.parent == venv / "bin" and p.name in scripts
                        and os.access(p, os.X_OK)
                        and p.read_bytes() == expected_console_script(venv, scripts[p.name]),
                        "GENERATED_SCRIPT")
                recorded_scripts.add(p.name)
        require(recorded_scripts == set(scripts), "GENERATED_SCRIPT_SET")
        require(set(entries) <= recorded and not expected & recorded, "INSTALLED_RECORD_SET")
        expected.update(recorded)
    require(file_set(site) == expected, "UNLISTED_SITE_INPUT")
    if record_paths is not None:
        record_paths.update(all_records)
    return {"wheels": len(rows), "site_files": len(expected),
            "record_files": len(all_records),
            "records_sha256": hashlib.sha256(
                "".join(digest(p) + "  " + p.relative_to(venv).as_posix() + "\n"
                        for p in sorted(all_records)).encode()).hexdigest()}


def capture_venv_seed(venv, base_python):
    """Admit only the ordinary --without-pip --copies skeleton."""
    verify_venv(venv, base_python, empty=True)
    snap = private_snapshot(venv)
    files, dirs = snap
    # CPython 3.14's UTF-8 POSIX setup_python also creates the exact
    # mathematical italic pi alias U+1D70B + thon with --copies.
    # It is optional, but if present it must pass the SAME private
    # regular-file, copied-executable and digest checks as every alias.
    aliases = ("python", "python3", "python3.14", "\U0001d70bthon")
    allowed = {"pyvenv.cfg", ".gitignore", "bin/activate", "bin/activate.csh",
               "bin/activate.fish", "bin/Activate.ps1"}
    allowed.update("bin/" + alias for alias in aliases)
    require({p.relative_to(venv).as_posix() for p in files} <= allowed
            and {p.relative_to(venv).as_posix() for p in dirs} <= {
                "bin", "include", "include/python3.14", "lib",
                "lib/python3.14", "lib/python3.14/site-packages"},
            "VENV_SEED_SET")
    for alias in aliases:
        p = venv / "bin" / alias
        if p in files:
            require(os.access(p, os.X_OK) and digest(p) == digest(base_python),
                    "COPIED_PYTHON_ALIAS")
    return snap


def capture_installed_venv(venv, base_python, wheelhouse, rows, seed):
    site = verify_venv(venv, base_python)
    records = set()
    summary = verify_installed(venv, site, wheelhouse, rows, record_paths=records)
    snap = private_snapshot(venv)
    files, dirs = snap
    seed_files, seed_dirs = seed
    expected_dirs = set(seed_dirs)
    for p in records:
        expected_dirs.update(parent for parent in p.parents
                             if parent != venv and parent.is_relative_to(venv))
    require(set(files) == set(seed_files) | records and dirs == expected_dirs
            and all(files.get(p) == stamp for p, stamp in seed_files.items()),
            "VENV_GENERATED_SET")
    return snap, summary


def verify_report(path, wheelhouse, rows):
    obj = json.loads(regular(path, private=True).read_text())
    require(type(obj.get("install")) is list, "INSTALL_REPORT")
    wanted = {w.name: w for w in rows}
    seen = set()
    for item in obj["install"]:
        meta, src = item["metadata"], item["download_info"]
        name = re.sub(r"[-_.]+", "-", meta["name"]).lower()
        require(name in wanted and name not in seen, "INSTALL_REPORT_SET")
        w = wanted[name]
        url = urlsplit(src["url"])
        require(meta["version"] == w.version and url.scheme == "file"
                and not url.netloc and not url.query and not url.fragment
                and unquote(url.path) == str(wheelhouse / w.filename)
                and src["archive_info"]["hashes"]["sha256"] == w.sha256,
                "INSTALL_REPORT_SOURCE")
        seen.add(name)
    require(seen == set(wanted), "INSTALL_REPORT_SET")


def verify_pipfile_lock(path, index, rows):
    data = json.loads(regular(path, private=True).read_text())
    wanted = {w.name: w for w in rows if w.name != "pip"}
    require(set(data.get("default", {})) == set(wanted)
            and data.get("develop") == {}, "PIPENV_LOCK_SET")
    meta = data["_meta"]
    require(HEX64.fullmatch(meta["hash"]["sha256"])
            and len(meta["sources"]) == 1
            and meta["sources"][0]["url"].rstrip("/") == index.as_uri()
            and meta["sources"][0]["name"] == "local-wheels", "PIPENV_LOCK_SOURCE")
    for name, w in wanted.items():
        item = data["default"][name]
        require(item["version"] == "==" + w.version
                and set(item["hashes"]) == {"sha256:" + w.sha256},
                "PIPENV_LOCK_IDENTITY")
    return digest(path)


def verify_manifest(root, manifest, expected_hash):
    exact(manifest, expected_hash)
    rows = parse_hashes(manifest)
    for name, sha in rows.items():
        require(name.startswith("./"), "MANIFEST_NAME")
        rel = name[2:]
        relative(rel)
        exact(root / rel, sha)
    return len(rows)


def verify_local_git(root):
    dotgit = directory(root / ".git", private=False)
    for name in ("objects/info/alternates", "objects/info/http-alternates",
                 "info/grafts", "config.worktree", "commondir", "shallow",
                 "refs/replace", "worktrees"):
        p = dotgit / name
        require(not p.exists() and not p.is_symlink(), "GIT_REDIRECT_OR_PARTIAL")
    # Inspect only configuration names and non-secret core boolean values;
    # no credential lookup, includes, remote contact or config value logging.
    sections = {}
    section = None
    # Accept the small ordinary clone config grammar only. Do not let
    # ConfigParser/Git disagree about continuation or include directives.
    for line in regular(dotgit / "config").read_text().splitlines():
        if not line.strip() or line.lstrip().startswith(("#", ";")):
            continue
        require("\\" not in line and "\x00" not in line, "GIT_CONFIG_SYNTAX")
        m = re.fullmatch(r'\[(core|remote "origin"|branch "[^"\r\n]+")\]', line)
        if m:
            section = m.group(1)
            require(section not in sections, "GIT_CONFIG_DUPLICATE")
            sections[section] = {}
            continue
        kv = re.fullmatch(r"[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*(.*)", line)
        require(kv is not None and section is not None, "GIT_CONFIG_SYNTAX")
        key, value = kv.groups()
        key = key.lower()
        require(key not in sections[section], "GIT_CONFIG_DUPLICATE")
        sections[section][key] = value.strip()
    core_allowed = {"repositoryformatversion", "filemode", "bare",
                    "logallrefupdates", "ignorecase", "precomposeunicode"}
    require("core" in sections, "GIT_CORE_CONFIG")
    for section, values in sections.items():
        keys = set(values)
        if section == "core":
            require(keys <= core_allowed and values.get("bare", "false") == "false"
                    and values.get("repositoryformatversion", "0") == "0",
                    "GIT_CORE_CONFIG")
            require(all(values[k].lower() in {"true", "false"}
                        for k in keys - {"repositoryformatversion"}), "GIT_CORE_CONFIG")
        elif section == 'remote "origin"':
            require(keys <= {"url", "fetch"}, "GIT_REMOTE_CONFIG")
        else:
            require(keys <= {"remote", "merge"}, "GIT_BRANCH_CONFIG")
    for folder in (dotgit / "objects", dotgit / "refs"):
        directory(folder, private=False)
        for parent, dirs, files in os.walk(folder, followlinks=False):
            for name in dirs:
                directory(Path(parent) / name, private=False)
            for name in files:
                regular(Path(parent) / name)
    return dotgit


def run_child(step, event, index, deadline, still_live):
    """One original child; no timeout kill, replay, shell or automatic cleanup."""
    name = step["step"]
    require(re.fullmatch(r"[a-z0-9_]+", name), "STEP_NAME")
    still_live()
    require(time.monotonic() + 2 < deadline, "PREPARATION_BUDGET")
    tag = event / f"{index:02d}-{name}"
    record(tag.with_suffix(".start.json"), {
        "step": name, "argv": step["argv"], "cwd": step["cwd"],
        "environment": step["env"], "started_epoch": int(time.time())})
    with tag.with_suffix(".stdout").open("xb") as out, tag.with_suffix(".stderr").open("xb") as err:
        proc = subprocess.Popen(step["argv"], cwd=step["cwd"], env=step["env"],
                                stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        record(tag.with_suffix(".pid.json"), {"pid": proc.pid})
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            still_live(full=False)
            require(time.monotonic() < deadline, "CHILD_EXIT_UNKNOWN")
            time.sleep(0.2)
        out.flush()
        err.flush()
        os.fsync(out.fileno())
        os.fsync(err.fileno())
    record(tag.with_suffix(".exit.json"), {
        "returncode": rc, "stdout_sha256": digest(tag.with_suffix(".stdout")),
        "stderr_sha256": digest(tag.with_suffix(".stderr")),
        "descendants_clean": "NOT_PROVEN"})
    require(rc == 0, "PREPARATION_CHILD_FAILED")
    still_live()
    require(time.monotonic() < deadline, "PREPARATION_BUDGET")
    return tag.with_suffix(".stdout").read_bytes()


def verify_normal_startup(raw, target, base_python, work, selected_dirs, modules):
    data = json.loads(raw)
    site = target / "lib/python3.14/site-packages"
    stdlib = base_python.parent.parent / "lib/python3.14"
    zip_path = stdlib.parent / "python314.zip"
    require(data["version"] == [3, 14, 7] and data["user_site"] is False
            and Path(data["prefix"]).resolve(strict=True) == target
            and Path(data["executable"]).resolve(strict=True) == target / "bin/python"
            and Path(data["base_prefix"]).resolve(strict=True) == base_python.parent.parent,
            "NORMAL_STARTUP_PREFIX")
    allowed = {work, site, stdlib, stdlib / "lib-dynload", zip_path}
    # The exact Homebrew split formula dirs are known from sitecustomize.py.
    for logical in ("/opt/homebrew/opt/python-tk@3.14/libexec",
                    "/opt/homebrew/opt/python-gdbm@3.14/libexec"):
        if logical in selected_dirs:
            allowed.add(Path(selected_dirs[logical]))
    for name in data["path"]:
        path = (Path(name) if name else work).resolve()
        require(path in allowed, "NORMAL_STARTUP_PATH")
    require(Path(data["sitecustomize"]).resolve(strict=True) == stdlib / "sitecustomize.py",
            "NORMAL_STARTUP_HOOK")
    require(set(data["modules"]) == set(modules), "NORMAL_STARTUP_MODULE_SET")
    for name, origin in data["modules"].items():
        require(type(origin) is str and Path(origin).resolve(strict=True).is_relative_to(site),
                "NORMAL_STARTUP_MODULE_ORIGIN")
    return data


def run_initialization(root, control, grant, event, live, *, selected_dirs=None, runner=run_child):
    # Load only this explicitly locked controller source, never a project import.
    p = runpy.run_path(str(control / "tools/local_mvp_dependency_plan.py"))
    raw = (control / "tools/local_mvp_wheels_cp314_arm64.sha256").read_bytes()
    rows = p["parse_lock"](raw)
    py = Path(p["BASE_PYTHON"])
    exact(py, BASE_SHA256)
    wheelhouse = root / "wheelhouse"
    verify_wheelhouse(wheelhouse, rows)
    plan = p["build_plan"](str(root), str(control), raw)
    deadline = time.monotonic() + min(grant["budget_seconds"],
                                      max(0, grant["expires_epoch"] - int(time.time())))
    work = root / "dependency-preparation"
    # No implicit re-use, including after a failed prior install.
    for dest in (work, root / "runtime-python",
                 root / "fixtures/six/workspace/py-pipenv/.venv",
                 root / "fixtures/six/workspace/py-pipenv/Pipfile",
                 root / "fixtures/six/workspace/py-pipenv/Pipfile.lock",
                 root / "product-checkout", root / "fixtures/mixed/workspace/.git"):
        require(not dest.exists() and not dest.is_symlink(), "PREVIOUS_PREPARATION_STATE")
    for name in plan["directories_to_create_exclusively"]:
        dest = Path(name)
        require(dest.is_relative_to(root), "PLAN_WRITE_SCOPE")
        live()
        directory(dest.parent)
        dest.mkdir(mode=0o700)
    # The preparation-only HOME/cache is private. This is not the real
    # product's pwd-derived HOME or the L04-A launch environment.
    for name in ("home", "xdg-cache", "xdg-config", "xdg-data", "virtualenv-app-data"):
        (work / name).mkdir(mode=0o700)
    generated_hashes = {}
    for name, contents in plan["files_to_create_exclusively"].items():
        dest = Path(name)
        require(dest.is_relative_to(root), "PLAN_WRITE_SCOPE")
        live()
        write_new(dest, contents)
        generated_hashes[dest] = hashlib.sha256(contents.encode()).hexdigest()
    fixture_root = root / "fixtures"
    fixture_manifest = root / "evidence/fixtures.sha256"
    exact(fixture_manifest, FIXTURE_SHA256)
    fixed_fixtures = {Path(name): sha for name, sha in parse_hashes(fixture_manifest).items()}
    require(all(p.is_relative_to(fixture_root) for p in fixed_fixtures), "FIXTURE_SET")
    initial_dirs = scan_shape(fixture_root, private=True)[1]
    project = fixture_root / "six/workspace/py-pipenv"
    mixed_git = fixture_root / "mixed/workspace/.git"
    targets = {"runtime": (root / "runtime-python", rows),
               "pipenv": (project / ".venv", tuple(w for w in rows if w.name in PYTEST_NAMES))}
    venv_states = {}
    approved_generated_dirs = set()
    planned_dirs = {Path(name) for name in plan["directories_to_create_exclusively"]}
    planned_dirs.update(work / name for name in
                        ("home", "xdg-cache", "xdg-config", "xdg-data", "virtualenv-app-data"))
    index = work / "simple"

    def stage_guard():
        # No re-baselining from arbitrary files left by a previous child.
        verify_wheelhouse(wheelhouse, rows)
        exact(fixture_manifest, FIXTURE_SHA256)
        for path, sha in {**fixed_fixtures, **generated_hashes}.items():
            exact(path, sha)
        generated_fixtures = {p for p in generated_hashes if p.is_relative_to(fixture_root)}
        exclusions = approved_generated_dirs & {
            project / ".venv", mixed_git}
        files, dirs, links = scan_shape(fixture_root, private=True, excluded=exclusions)
        require(not links and files == set(fixed_fixtures) | generated_fixtures
                and dirs == initial_dirs, "FIXTURE_SET")
        for path in (project / ".venv", mixed_git, root / "runtime-python"):
            if path not in approved_generated_dirs:
                require(not path.exists() and not path.is_symlink(), "UNEXPECTED_GENERATED_ROOT")
        expected_top = {p for p in planned_dirs | set(generated_hashes) if p.parent == work}
        require(set(work.iterdir()) == expected_top, "WORK_INPUT_SET")
        for p in planned_dirs:
            directory(p)
        index_files, index_dirs, index_links = scan_shape(index, private=True)
        require(not index_links
                and index_files == {p for p in generated_hashes if p.is_relative_to(index)}
                and index_dirs == {p for p in planned_dirs if p != index and p.is_relative_to(index)},
                "INDEX_INPUT_SET")
        # These are deliberately empty config/template locations. Cache and
        # temp output are not treated as import roots or source qualification.
        for name in ("home", "xdg-config", "xdg-data", "empty-git-hooks",
                     "empty-git-template", "unused-virtualenvs"):
            require(not list((work / name).iterdir()), "WORK_CONFIG_DRIFT")
        for target, snapshot in venv_states.items():
            verify_private_snapshot(target, snapshot)
            # Only the exact empty Pipenv-generated directory is admitted at
            # the lock transition. Preserve its private mode on later steps.
            src = target / "src"
            if target == targets["pipenv"][0] and src in snapshot[1]:
                require(stat.S_IMODE(directory(src).lstat().st_mode) == 0o700,
                        "PIPENV_SRC_OUTPUT")
        if mixed_git in approved_generated_dirs:
            verify_local_git(mixed_git.parent)

    step_no = 0

    def execute(step, *, git_source=None):
        nonlocal step_no
        step_no += 1
        live()
        stage_guard()
        s = dict(step, argv=list(step["argv"]), env=dict(step["env"]))
        s["env"].update(HOME=str(work / "home"), TMPDIR=str(work / "tmp"),
                        XDG_CACHE_HOME=str(work / "xdg-cache"),
                        XDG_CONFIG_HOME=str(work / "xdg-config"),
                        XDG_DATA_HOME=str(work / "xdg-data"),
                        VIRTUALENV_OVERRIDE_APP_DATA=str(work / "virtualenv-app-data"),
                        PYTHONDONTWRITEBYTECODE="1")
        if s["argv"][0] == "/usr/bin/git":
            s["argv"][0] = grant["git_executable"]
            s["env"].update(GIT_EXEC_PATH=grant["git_exec_path"],
                            GIT_OPTIONAL_LOCKS="0")
            # Requalify the actual repository at each consuming dispatch.
            # In particular a clean initial control check does not permit
            # a later local clone to consume newly introduced alternates.
            if git_source is None:
                require(s["step"] == "mixed_init_local_only", "GIT_SOURCE_NOT_BOUND")
            else:
                dotgit = verify_local_git(git_source)
                if s["step"] == "product_local_clone_without_checkout":
                    require(regular(dotgit / "HEAD").read_text() ==
                            grant["control_head"] + "\n", "CONTROL_HEAD_DRIFT")
        return runner(s, event, step_no, deadline, live)

    git_env = next(s["env"] for s in plan["steps"] if s["step"] == "mixed_init_local_only")

    def git_step(name, args, cwd=control):
        return execute({"step": name, "argv": ["/usr/bin/git", "-c", "core.fsmonitor=false",
                        "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
                        "cwd": str(work), "env": git_env}, git_source=cwd)

    # Before Git can process local config or objects, reject config that
    # could include/redirect sources or invoke external helpers.
    verify_local_git(control)
    # Before cloning or installing, inspect the actual trusted Git checkout.
    require(git_step("control_head", ["rev-parse", "--verify", "HEAD"]).strip().decode()
            == grant["control_head"], "CONTROL_HEAD")
    require(git_step("control_tree", ["rev-parse", "--verify", "HEAD^{tree}"]).strip().decode()
            == grant["control_tree"], "CONTROL_TREE")
    require(not git_step("control_status", ["status", "--porcelain=v1",
                        "--untracked-files=all", "--ignored=matching"]).strip(), "CONTROL_DIRTY")
    record(event / "control-identity.json", {"head": grant["control_head"],
                                           "tree": grant["control_tree"]})
    reports = {}
    pipenv_rows = tuple(w for w in rows if w.name in PYTEST_NAMES)
    git_sources = {
        "product_local_clone_without_checkout": control,
        "product_exact_checkout": root / "product-checkout",
        "mixed_stage_synthetic_initial_file": mixed_git.parent,
    }
    for step in plan["steps"]:
        name = step["step"]
        label = name.split("_", 1)[0]
        if label in targets:
            target, selected = targets[label]
            if name.endswith("_copied_prefix_before_install"):
                verify_venv(target, py, empty=True)
            if name.endswith("_offline_resolve_and_install"):
                verify_wheelhouse(wheelhouse, rows)
                verify_venv(target, py, empty=True)
                # Check the actual pinned pip's installation scheme BEFORE writes.
                scheme = ("import sys; sys.path.insert(0,sys.argv[1]); "
                          "from pip._internal.locations import get_scheme; "
                          "from pathlib import Path; p=Path(sys.argv[2]); "
                          "s=get_scheme('m1',prefix=str(p)); "
                          "assert Path(s.purelib)==p/'lib/python3.14/site-packages' "
                          "and Path(s.platlib)==p/'lib/python3.14/site-packages' "
                          "and Path(s.scripts)==p/'bin' and Path(s.data)==p "
                          "and Path(s.headers).is_relative_to(p)")
                execute(dict(step, step=label + "_offline_scheme",
                             argv=[str(target / "bin/python"), "-I", "-S", "-B", "-c", scheme,
                                   str(wheelhouse / p["PIP_BOOTSTRAP"]), str(target)]))
            if name.endswith("_prefix_probe") or name.endswith("_dependency_check"):
                site = verify_venv(target, py)
                verify_installed(target, site, wheelhouse, selected)
        execute(step, git_source=git_sources.get(name))
        if name.endswith("_create_copied_venv"):
            target, selected = targets[label]
            venv_states[target] = capture_venv_seed(target, py)
            approved_generated_dirs.add(target)
        elif name == "mixed_init_local_only":
            verify_local_git(mixed_git.parent)
            approved_generated_dirs.add(mixed_git)
        if name.endswith("_prefix_probe"):
            target, selected = targets[label]
            modules = ["pytest", "pip"] if label == "pipenv" else [
                "pytest", "pip", "mcp", "httpx2", "httpx", "uvicorn", "starlette"]
            probe = (
                "import sys,site,json,importlib.util; "
                "names=sys.argv[1:]; "
                "print(json.dumps({'version':list(sys.version_info[:3]),"
                "'prefix':sys.prefix,'base_prefix':sys.base_prefix,"
                "'executable':sys.executable,'user_site':site.ENABLE_USER_SITE,"
                "'path':sys.path,'sitecustomize':sys.modules['sitecustomize'].__file__,"
                "'modules':{n:importlib.util.find_spec(n).origin for n in names}}))"
            )
            observed = execute(dict(step, step=label + "_normal_startup_selection",
                              argv=[str(target / "bin/python"), "-B", "-c", probe, *modules]))
            require(selected_dirs is not None, "SELECTED_DIRECTORIES_REQUIRED")
            record(event / (label + "-startup-selection.json"),
                   verify_normal_startup(observed, target, py, work, selected_dirs, modules))
        if name.endswith("_offline_resolve_and_install"):
            target, selected = targets[label]
            site = verify_venv(target, py)
            report_path = work / (label + "-install-report.json")
            verify_report(report_path, wheelhouse, selected)
            generated_hashes[report_path] = digest(report_path)
            venv_states[target], reports[label] = capture_installed_venv(
                target, py, wheelhouse, selected, venv_states[target])
            record(event / (label + "-installed.json"), reports[label])
        elif name == "pipenv_generate_actual_lock":
            project = root / "fixtures/six/workspace/py-pipenv"
            lock_digest = verify_pipfile_lock(project / "Pipfile.lock", work / "simple", pipenv_rows)
            generated_hashes[project / "Pipfile.lock"] = lock_digest
            # INIT-004: lock returned zero and produced an additional src/
            # directory. Permit only this exact empty private output at this
            # one transition, not arbitrary new files or changed old stamps.
            live()
            target = targets["pipenv"][0]
            require(target in venv_states, "PIPENV_SRC_STATE")
            venv_states[target] = admit_pipenv_lock_src(target, venv_states[target])
            # Genuine Pipenv's own lock-freshness check; no sync/install.
            execute(dict(step, step="pipenv_verify_actual_lock", argv=[p["PIPENV"], "verify"]))
            exact(project / "Pipfile.lock", lock_digest)
            record(event / "pipenv-lock.json", {
                "sha256": lock_digest, "pipfile_sha256": digest(project / "Pipfile")})
        elif name == "product_exact_checkout":
            product = root / "product-checkout"
            require(git_step("product_head", ["rev-parse", "--verify", "HEAD"], product
                             ).strip().decode() == PRODUCT_HEAD, "PRODUCT_HEAD")
            require(git_step("product_tree", ["rev-parse", "--verify", "HEAD^{tree}"], product
                             ).strip().decode() == PRODUCT_TREE, "PRODUCT_TREE")
            require(verify_manifest(product, product / "MANIFEST.sha256", PRODUCT_MANIFEST)
                    == 441, "PRODUCT_MANIFEST")
            require(not git_step("product_status", ["status", "--porcelain=v1",
                                "--untracked-files=all", "--ignored=matching"], product).strip(),
                    "PRODUCT_DIRTY")
            git_step("product_remove_local_origin", ["remote", "remove", "origin"], product)
            require(not git_step("product_no_remote", ["remote"], product).strip(),
                    "PRODUCT_REMOTE")
        elif name == "mixed_stage_synthetic_initial_file":
            mixed = root / "fixtures/mixed/workspace"
            require(not git_step("mixed_no_remote", ["remote"], mixed).strip(), "MIXED_REMOTE")
            staged = git_step("mixed_staged", ["diff", "--cached", "--name-only"], mixed)
            require(staged == b"py-direct/safe.txt\n", "MIXED_INDEX")
    live()
    stage_guard()
    for label, (target, selected) in targets.items():
        site = verify_venv(target, py)
        reports[label] = verify_installed(target, site, wheelhouse, selected)
    result = {"status": "PRIVATE_INITIALIZATION_COMPLETE_NOT_NATIVE_QUALIFIED",
              "installed": reports, "product_head": PRODUCT_HEAD, "product_tree": PRODUCT_TREE,
              "native": "NOT_RUN", "selected_inputs": "REVIEW_REQUIRED_FOR_NATIVE"}
    record(event / "complete.json", result)
    return result


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 4 or args[0] != "--from-reviewed-bootstrap":
        print("BLOCKED: REVIEWED_PREPARATION_BOOTSTRAP_REQUIRED", file=sys.stderr)
        return 78
    try:
        require(sys.platform == "darwin" and os.getuid() == os.geteuid() == 501
                and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
                "BOOTSTRAP_RUNTIME")
        root, control = directory(args[1]), directory(args[2], private=False)
        require(HEX64.fullmatch(args[3]), "APPROVAL_DIGEST")
        bundle_parent = directory(root / "evidence/initialization-grants")
        bundle = directory(bundle_parent / args[3])
        approval = bundle / APPROVAL_NAME
        regular(approval, private=True)
        exact(approval, args[3])
        grant = json.loads(approval.read_text())
        require(grant["scope"] == "LOCAL_M1_PRIVATE_OFFLINE_INITIALIZATION"
                and grant["root"] == str(root) and grant["uid"] == 501
                and grant["design"] == DESIGN and grant["parent"] == PARENT
                and grant["product_head"] == PRODUCT_HEAD and grant["product_tree"] == PRODUCT_TREE
                and grant["attempt"] == 1 and type(grant["budget_seconds"]) is int
                and 0 < grant["budget_seconds"] <= MAX_SECONDS, "APPROVAL_SCOPE")
        require(type(grant["run_id"]) is str and re.fullmatch(r"[a-zA-Z0-9_-]{12,80}", grant["run_id"]),
                "RUN_ID")
        event = directory(root / "events" / EVENT_NAME)
        require(time.time() < grant["expires_epoch"]
                and not (event / "revoked").exists()
                and not (event / "revoked").is_symlink(), "BOOTSTRAP_EXPIRED_OR_REVOKED")
        os.umask(0o077)
        claim_bootstrap(event, args[3], grant["run_id"])
        exact(root / "evidence/inputs-candidate.tsv", INPUT_SHA256)
        exact(root / "wheel-acquisition/sources.tsv", SOURCES_SHA256)
        exact(control / "MANIFEST.sha256", grant["control_manifest_sha256"])
        require(grant["control"] == str(control)
                and grant["design_sha256"] == "91e7c782dcce65ad1db7c4af7758338da6f18ce4af450263b83fb2d530de7d90"
                and grant["parent_sha256"] == "513b2d23614f2474eae902a3cf2f08497baeb944eafaa3d230f7c4086ac69c85"
                and grant["input_candidate_sha256"] == INPUT_SHA256
                and grant["wheel_lock_sha256"] == WHEEL_SHA256
                and grant["source_index_sha256"] == SOURCES_SHA256, "APPROVAL_BINDING")
        selected = bundle / SELECTED_NAME
        exact(selected, grant["selected_sha256"])
        hashes = parse_hashes(selected)
        verify_observed_aliases(hashes)
        require(grant["git_executable"] in hashes and grant["git_exec_path"].startswith("/"),
                "GIT_SELECTED_IDENTITY")
        link_lock = bundle / "initialize-selected.links"
        absent_lock = bundle / "initialize-selected.absent"
        dirs_lock = bundle / "initialize-selected.dirs"
        exact(link_lock, grant["selected_links_sha256"])
        exact(absent_lock, grant["selected_absent_sha256"])
        exact(dirs_lock, grant["selected_dirs_sha256"])
        links = {}
        for row in link_lock.read_text().splitlines():
            name, target = row.split("\t")
            path = Path(name)
            require(path not in links and path.is_symlink()
                    and os.readlink(path) == target, "SELECTED_LINK_DRIFT")
            links[path] = target
        absent = [Path(name) for name in absent_lock.read_text().splitlines()]
        dirs = {}
        for row in dirs_lock.read_text().splitlines():
            name, resolved, sha = row.split("\t")
            path = Path(name)
            require(path not in dirs and path.resolve(strict=True) == Path(resolved),
                    "SELECTED_DIRECTORY_DRIFT")
            dirs[path] = (Path(resolved), sha)
        def check_dirs():
            for path, (resolved, sha) in dirs.items():
                require(path.resolve(strict=True) == resolved, "SELECTED_DIRECTORY_DRIFT")
                names = sorted(os.fsencode(str(path / n)) + b"\n" for n in os.listdir(path))
                require(hashlib.sha256(b"".join(names)).hexdigest() == sha,
                        "SELECTED_DIRECTORY_SET_DRIFT")
        check_dirs()
        # Recheck actual external files against the independently reviewed
        # selection. Known original inventory entries are locked by the shell.
        fixed = {}
        for name, sha in hashes.items():
            path = regular(name)
            exact(path, sha)
            fixed[path] = file_stamp(path)
        inventories = []
        for name, installation, files_sha, links_sha in INVENTORIES:
            files_path = root / "evidence" / (name + ".sha256")
            links_path = root / "evidence" / (name + ".links")
            exact(files_path, files_sha)
            exact(links_path, links_sha)
            inventory = parse_hashes(files_path)
            if name == "cpython_stdlib":
                baseline_path, baseline_sha = files_path, files_sha
                files_path = bundle / "cpython_stdlib.sha256"
                files_sha = grant["cpython_stdlib_sha256"]
                regular(files_path, private=True)
                exact(files_path, files_sha)
                current = parse_hashes(files_path)
                verify_cpython_inventory_extension(inventory, current)
                inventory = current
            expected_files = {Path(path) for path in inventory}
            expected_links = {Path(path) for path in links_path.read_text().splitlines()}
            require(expected_links <= set(links), "INVENTORY_LINK_COVERAGE")
            original_dirs = verify_inventory_shape(installation, expected_files, expected_links)
            inventories.append((installation, expected_files, expected_links, original_dirs,
                                files_path, files_sha, links_path, links_sha))
            for path, sha in inventory.items():
                exact(Path(path), sha)
                fixed[regular(path)] = file_stamp(Path(path))
        for path in (Path(sys.executable), Path(sys.executable).parent.parent / "Python",
                     control / "tools/local_mvp_initialize.py",
                     control / "tools/local_mvp_initialize.sh",
                     control / "tools/local_mvp_dependency_plan.py",
                     control / "tools/local_mvp_wheels_cp314_arm64.sha256",
                     control / "MANIFEST.sha256"):
            fixed[regular(path)] = file_stamp(path)
        started = time.monotonic()

        def live(*, full=True):
            require(os.getuid() == os.geteuid() == 501
                    and directory(root) == root and directory(event) == event
                    and not (event / "revoked").exists()
                    and not (event / "revoked").is_symlink()
                    and time.time() < grant["expires_epoch"]
                    and time.monotonic() - started < grant["budget_seconds"]
                    and shutil.disk_usage(root).free >= 1024**3, "PREPARATION_STOP")
            exact(approval, args[3])
            if full:
                directory(bundle_parent)
                directory(bundle)
                exact(baseline_path, baseline_sha)
                exact(selected, grant["selected_sha256"])
                exact(link_lock, grant["selected_links_sha256"])
                exact(absent_lock, grant["selected_absent_sha256"])
                exact(dirs_lock, grant["selected_dirs_sha256"])
                verify_observed_aliases(hashes)
                require(all(file_stamp(path) == stamp for path, stamp in fixed.items()),
                        "SELECTED_INPUT_DRIFT")
                require(all(path.is_symlink() and os.readlink(path) == target
                            for path, target in links.items()), "SELECTED_LINK_DRIFT")
                require(all(not p.exists() and not p.is_symlink() for p in absent),
                        "SELECTED_ABSENCE_DRIFT")
                check_dirs()
                for installation, files, aliases, original_dirs, fp, fs, lp, ls in inventories:
                    exact(fp, fs)
                    exact(lp, ls)
                    verify_inventory_shape(installation, files, aliases, original_dirs)

        result = run_initialization(root, control, grant, event, live,
                                    selected_dirs={str(p): str(value[0])
                                                   for p, value in dirs.items()})
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Blocked, OSError, ValueError, KeyError, TypeError, IndexError,
            configparser.Error, zipfile.BadZipFile) as exc:
        # No cleanup, retry, kill or further child. Private raw logs remain.
        reason = str(exc) if isinstance(exc, Blocked) else type(exc).__name__
        print("BLOCKED: LOCAL_M1_INITIALIZATION_" + reason, file=sys.stderr)
        print("NATIVE=NOT_RUN", file=sys.stderr)
        return 78


def file_stamp(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode), "INPUT_TYPE_DRIFT")
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns)


if __name__ == "__main__":
    raise SystemExit(main())
