"""Rev1.5 bounded synthetic fixture reuse; no native entrypoint.

The qualified outer controller must own the common resource lock and verify
actual prior effects, current inputs and Owner session before calling this.
Never use on a real project, source checkout, installed venv or old state.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat

from repeatable_dev_control import dir_identity, fsync_dir, is_digest, require

FIXED = {
    'py-direct/src/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'py-direct/src/example.py': '5db028e2723bc88cf5657f92b784f28683657f7459caf7f0c54299bf6cb4b3fc',
    'py-direct/test_fixture.py': '49ecc4f7026f5ca0f6ae98a4efd0ba8a96753e0db96b24886e4c7caa7e6325de',
    'py-pipenv/Pipfile': '53d08599df3dab5601f447063287459b09e4807b368dbe20d58997329f826957',
    'py-pipenv/Pipfile.lock': '4c95900bd343b3973afd883163be01673acdf48d3d2ac843823888c522563213',
    'py-pipenv/test_fixture.py': 'c3ab002b57cf72e5cffc8770c4c5abdb25352b299dfee37a6f98f2b7c2d778d1',
    'go-project/cmd/app/main.go': '55a60bb97151b2b4b680462447ce60ec34511b14fa10d77440c97b9777101566',
    'go-project/fixture.go': 'de21b24d013f280f0b6f6af79ed2b7ce518f96daebbb6fd36f126a4308270884',
    'go-project/fixture_test.go': '04cb898a5e57a6d2e2b5febecf9eefacce0a525dfde9143922e5d2ca8f313654',
    'go-project/go.mod': 'a1b5db0f5e666c497cc113db472ff0ab104f3463f69c187999b712e517fcf834',
}
OVERLAP = '2af3a5732c412333e08b539535554bb5ddff42f384c136844c73edfd67a96139'
INITIAL = b'INITIAL\n'
O1_OVERLAY_SHA = 'b576b6edafe1f1924fad908294e07ab77846df909b8626562697fcbc9991d099'


def fixed_paths(*,o1=False):
    return dict(FIXED,**({'py-direct/conftest.py':O1_OVERLAY_SHA,'py-pipenv/conftest.py':O1_OVERLAY_SHA} if o1 else {}))


def file_identity(path, limit):
    dir_identity(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and not before.st_mode & 0o022 and before.st_nlink == 1
                and 0 <= before.st_size <= limit, 'unsafe synthetic file')
        def ident(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                    s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(limit + 1)
        require(len(raw) == before.st_size and ident(before) == ident(os.fstat(fd)) == ident(path.lstat()),
                'synthetic file drift')
        return raw, {'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)}, ident(before)
    finally:
        os.close(fd)


def generated_paths(direct_tag, s3_tag, direct_pytest, s3_pytest, *, o1=False, historical=False):
    for tag in (direct_tag, s3_tag):
        require(type(tag) is str and re.fullmatch(r'cpython-[0-9]{2,3}', tag), 'unknown cache tag')
    for ver in (direct_pytest, s3_pytest):
        require(type(ver) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', ver), 'unknown pytest version')
    names = {'go-project/bin/app': 64 * 1024 * 1024}
    for project, tag, version in (('py-direct', direct_tag, direct_pytest), ('py-pipenv', s3_tag, s3_pytest)):
        for leaf in ('README.md', 'CACHEDIR.TAG', '.gitignore', 'v/cache/nodeids', 'v/cache/lastfailed', 'v/cache/stepwise'):
            names[f'{project}/.pytest_cache/{leaf}'] = 2 * 1024 * 1024
        names[f'{project}/__pycache__/test_fixture.{tag}-pytest-{version}.pyc'] = 2 * 1024 * 1024
        names[f'{project}/__pycache__/test_fixture.{tag}.pyc'] = 2 * 1024 * 1024
        # The pinned O1 overlay is executable control evidence. A live
        # request must not select any unbound bytecode cache for it. Keep
        # prior archived outputs readable by exact digest, never executable.
        if o1 and historical:
            names[f'{project}/__pycache__/conftest.{tag}-pytest-{version}.pyc'] = 2 * 1024 * 1024
            names[f'{project}/__pycache__/conftest.{tag}.pyc'] = 2 * 1024 * 1024
    for leaf in ('__init__', 'example'):
        names[f'py-direct/src/__pycache__/{leaf}.{direct_tag}.pyc'] = 2 * 1024 * 1024
    return names


def inspect_workspace(workspace, expected_venv_sha, runtime, *, o1=False):
    """Read only explicitly named fixture/output paths. .venv remains opaque.

    The selected installed interpreter/package and cache provenance require
    separate current-input qualification; this is not an attestation of them.
    """
    dir_identity(workspace)
    require(type(runtime) is tuple and len(runtime) == 4, 'unbound runtime tags')
    generated = generated_paths(*runtime,o1=o1)
    require(is_digest(expected_venv_sha), 'missing expected venv identity')
    fixed = dict(fixed_paths(o1=o1), **{'py-direct/expected-venv.json': expected_venv_sha})
    dirs = {'', 'py-pipenv/.venv', 'go-project/bin'}
    for name in set(fixed) | set(generated) | {'py-pipenv/.venv', 'go-project/bin'}:
        p = Path(name).parent
        while p != Path('.'):
            dirs.add(str(p))
            p = p.parent
    found = {}
    for rel in sorted(dirs):
        directory = workspace / rel
        if not os.path.lexists(directory):
            require(not any(str(Path(name).parent) == rel for name in fixed)
                    and rel not in ('py-pipenv/.venv', 'go-project/bin'), 'missing fixture directory')
            continue
        dir_identity(directory)
        if rel == 'py-pipenv/.venv':
            continue  # never inspect or move installed venv contents here
        for entry in directory.iterdir():
            name = str(entry.relative_to(workspace))
            require(name in dirs or name in fixed or name in generated, 'unexpected fixture entry')
            if name in dirs:
                dir_identity(entry)
    for name, expected in fixed.items():
        _, actual, identity = file_identity(workspace / name, 2 * 1024 * 1024)
        require(actual['sha256'] == expected, 'fixed fixture drift: ' + name)
        if o1 and name.endswith('/conftest.py'):
            require(stat.S_IMODE(identity[2])==0o600,'O1 overlay mode drift')
    for name, limit in generated.items():
        path = workspace / name
        if os.path.lexists(path):
            _, actual, _ = file_identity(path, limit)
            found[name] = actual
    return found


def check_h1_identity(control,name,data,identity):
    sample=getattr(control,'h1_prior_sample',None)
    if sample is not None:
        require(sample.get(name)=={'bytes':data,'identity':list(identity[:2]),
                                   'mode':stat.S_IMODE(identity[2])},
                'H1 shared output identity changed before preservation')


def check_h1_outputs(control,workspace,runtime,prior_outputs,*,o1=False):
    """Read-only P3 sample continuity before EFFECTS and before any move."""
    sample=getattr(control,'h1_prior_sample',None)
    if sample is None:
        return
    limits=generated_paths(*runtime,o1=o1)
    require(o1 and set(sample)==set(prior_outputs)<=set(limits),
            'H1 shared output sample set drift')
    for name in sorted(prior_outputs):
        _,data,identity=file_identity(workspace/name,limits[name])
        require(data==prior_outputs[name],'H1 shared output bytes drift')
        check_h1_identity(control,name,data,identity)


def preserve_outputs(control, workspace, expected_venv_sha, runtime, prior_outputs, *, o1=False):
    """Non-destructive move of exact positively reconciled synthetic files.

    Prevalidate the whole workspace and prior output inventory before any
    write. An interrupted move leaves evidence and blocks; no auto rollback.
    Hard-link then unlink only the verified original after durable preservation.
    The transient two-link state is intentionally not eligible for reuse.
    """
    require(control.phase == 'SETUP', 'wrong preservation phase')
    control.reserve(0)
    actual = inspect_workspace(workspace, expected_venv_sha, runtime,o1=o1)
    generated = generated_paths(*runtime,o1=o1)
    require(type(prior_outputs) is dict and actual == prior_outputs, 'unreconciled generated outputs')
    check_h1_outputs(control,workspace,runtime,prior_outputs,o1=o1)
    archive = control.path / 'prior-generated'
    archive.mkdir(mode=0o700)
    fsync_dir(archive.parent)
    require(archive.stat().st_dev == workspace.stat().st_dev, 'cross-device preservation refused')
    for name, expected in sorted(actual.items()):
        control.reserve(0)
        src = workspace / name
        _, observed, identity = file_identity(src, generated[name])
        require(observed == expected, 'output changed before preservation')
        check_h1_identity(control,name,observed,identity)
        dst = archive / name
        parent = archive
        for part in Path(name).parts[:-1]:
            parent = parent / part
            if not os.path.lexists(parent):
                parent.mkdir(mode=0o700)
                fsync_dir(parent.parent)
            dir_identity(parent)
        os.link(src, dst, follow_symlinks=False)  # destination must not exist
        a, b = src.lstat(), dst.lstat()
        require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) == identity[:2]
                and a.st_nlink == b.st_nlink == 2 and a.st_size == expected['size'], 'preservation identity mismatch')
        fsync_dir(dst.parent)
        src.unlink()  # only the positively preserved, exact known synthetic output
        fsync_dir(src.parent)
        _, copied, copied_id = file_identity(dst, generated[name])
        require(copied == expected, 'preserved output mismatch')
        check_h1_identity(control,name,copied,copied_id)
    require(inspect_workspace(workspace, expected_venv_sha, runtime,o1=o1) == {}, 'generated outputs remain')
    return actual


def copy_fixed(src, dst, expected):
    raw, actual, _ = file_identity(src, 2 * 1024 * 1024)
    require(actual['sha256'] == expected, 'copy source mismatch')
    write_new(dst, raw)


def write_new(path, raw):
    dir_identity(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fsync_dir(path.parent)


def fresh_layout(control, prepared_root, expected_venv_sha, tools_sha, *, o1=False):
    """Create only fresh per-run config/fixture roots, no Git or Exec initialization.

    Static MIXED inputs are copied by pin; safe.txt is newly INITIAL. Do not
    copy old .git, markers, reports, state or venv. S3 stays at original path.
    """
    require(control.phase == 'SETUP', 'wrong layout phase')
    control.reserve(0)
    dir_identity(prepared_root)
    require(is_digest(expected_venv_sha) and is_digest(tools_sha), 'unbound selected inputs')
    root = control.path
    for rel in ('private', 'mixed', 'mixed/private', 'mixed/workspace', 'mixed/workspace/py-direct',
                'mixed/workspace/py-direct/src'):
        directory = root / rel
        directory.mkdir(mode=0o700)
        fsync_dir(directory.parent)
    for phase in ('private', 'mixed/private'):
        copy_fixed(prepared_root / 'private/mvp-exec-tools.json', root / phase / 'mvp-exec-tools.json', tools_sha)
    target = root / 'mixed/workspace'
    for rel, sha in fixed_paths(o1=o1).items():
        if rel.startswith('py-direct/'):
            copy_fixed(prepared_root / 'workspace' / rel, target / rel, sha)
    copy_fixed(prepared_root / 'workspace/py-direct/expected-venv.json', target / 'py-direct/expected-venv.json', expected_venv_sha)
    copy_fixed(prepared_root / 'mixed/workspace/py-direct/test_native_overlap.py', target / 'py-direct/test_native_overlap.py', OVERLAP)
    write_new(target / 'py-direct/safe.txt', INITIAL)
