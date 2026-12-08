"""Rev1.5 local adapter candidate; NO current native grant.

Trusted operator/approved same-UID model, not a sandbox. A must bind actual
private evidence and separately qualified package/session before use. All
live execution here is future, personally initiated; tests trap subprocess.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

import repeatable_dev_control as c
import repeatable_dev_fixtures as f
from repeatable_dev_workflow import raw_record, mixed_failure_names

MANIFEST_BLOB = '83fd4ec0a2189e037c8143121d9c445de95d80c4'
REQUIRED_ROLES = {'base_python', 'service_python', 'pipenv', 'go', 'git', 's3_python',
                  'product_git', 'service_pyvenv', 's3_pyvenv', 'service_pytest', 's3_pytest',
                  'httpx2', 'uvicorn', 'mcp'}
TOOL_ROLES = {'base_python', 'service_python', 'pipenv', 'go', 'git', 'product_git', 's3_python'}
PRODUCT_GIT_PATH = '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin'
FORBIDDEN_PREFIX = ('PYTHON', 'PIPENV_', 'PIP_', 'GIT_', 'GO', 'DYLD_', 'LD_', 'VIRTUAL_ENV',
                    'CONDA', 'UV_', 'PYTEST_', 'BASH_ENV', 'ENV', 'MCP_', 'XDG_CONFIG_HOME',
                    'XDG_CACHE_HOME', 'PYENV', 'ASDF', 'MISE', '__PYVENV_LAUNCHER__',
                    'WORKON_HOME', 'SSH_AUTH_SOCK', 'SSH_AGENT_PID', 'HTTP_PROXY', 'HTTPS_PROXY',
                    'ALL_PROXY', 'NO_PROXY', 'ACTIONS_ID_TOKEN_')
LEGACY_NAMES = ('EVENT_CONSUMED.txt', 'private/exec-state', 'mixed/private/exec-state', 'reports')


def hash_file(path, limit=1024*1024*1024, *, capture=None):
    """Original strict reader for protected source, state, evidence and config."""
    return _hash_file(path, limit, installed=False, capture=capture)


def file_sample_identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _hash_file(path, limit, *, installed, observed=None, capture=None):
    """Sample exact bytes and identity; only selected installed inputs may be writable."""
    c.require(path.is_absolute() and path.resolve(strict=True) == path, 'noncanonical input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if installed:
            c.require(observed is not None and file_sample_identity(st) == observed,
                      'installed input identity drift before open')
        c.require(stat.S_ISREG(st.st_mode) and 0 <= st.st_size <= limit and (installed or not st.st_mode & 0o022),
                  'unsafe bound input')
        h = hashlib.sha256()
        remaining = st.st_size
        while remaining:
            data = os.read(fd, min(remaining, 1024*1024))
            c.require(bool(data), 'input shortened')
            h.update(data)
            if capture is not None:
                capture.extend(data)
            remaining -= len(data)
        c.require(not os.read(fd, 1) and file_sample_identity(st) == file_sample_identity(os.fstat(fd)) == file_sample_identity(path.lstat()), 'input drift')
        return h.hexdigest()
    finally:
        os.close(fd)


class InstalledInputScope:
    """Rev1.7: installed-role exception only, never an adversarial sandbox.

    Prepared product, controller, fixture, session and history paths remain
    protected. The S3 venv root is a fixture directory; only its installed
    descendants are eligible for the installed-input exception.
    """
    def __init__(self, prepared=None, package_root=None, bundle_path=None):
        self.prepared = prepared
        self.s3 = prepared/'workspace/py-pipenv/.venv' if prepared is not None else None
        self.package = package_root if package_root is not None else Path(__file__).resolve().parent
        self.bundle = bundle_path

    @staticmethod
    def _physical_id(path):
        try:
            st = path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        return st.st_dev, st.st_ino

    @classmethod
    def _relation(cls, path, root):
        """0 outside, 1 same object, 2 descendant, including physical aliases.

        Compare existing objects and their actual ancestor identities, not
        spelling or case-folded prefixes. Missing paths retain lexical
        protection. No walk of the installed environment or HOME.
        """
        if root is None:
            return 0
        if path == root:
            return 1
        root_id = cls._physical_id(root)
        if root_id is not None and cls._physical_id(path) == root_id:
            return 1
        if path.is_relative_to(root):
            return 2
        if root_id is not None:
            for parent in path.parents:
                if cls._physical_id(parent) == root_id:
                    return 2
        return 0

    def protected(self, path):
        if self._relation(path, self.package) or self._relation(path, self.bundle):
            return True
        prepared = self._relation(path, self.prepared)
        s3 = self._relation(path, self.s3)
        # Only installed descendants of the actual S3 root qualify, never
        # that protected root itself (including an alternative spelling).
        return prepared == 1 or s3 == 1 or (prepared == 2 and s3 != 2)

    def protected_alias(self, path, st):
        # Check actual dual-role hardlinks, not a blanket link-count/writer
        # restriction. No installed tree or whole HOME scan, no file contents.
        if st.st_nlink <= 1:
            return False
        identity = (st.st_dev, st.st_ino)
        def matches(q):
            info = q.lstat()
            return stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == identity
        def error(exc):
            raise exc
        for root in dict.fromkeys(r for r in (self.prepared, self.package, self.bundle) if r is not None):
            if not os.path.lexists(root):
                continue
            root_info = root.lstat()
            if stat.S_ISREG(root_info.st_mode):
                if matches(root):
                    return True
                continue
            if not stat.S_ISDIR(root_info.st_mode):
                continue
            for parent, dirs, files in os.walk(root, followlinks=False, onerror=error):
                p = Path(parent)
                dirs[:] = [name for name in dirs if self._relation(p/name, self.s3) != 1 and self.protected(p/name)]
                for name in files:
                    q = p/name
                    if self.protected(q) and matches(q):
                        return True
        return False

    def protected_file(self, path, st):
        return self.protected(path) or self.protected_alias(path, st)

    def read(self, path, limit=1024*1024*1024, *, lexical=None, capture=None):
        # Protected roles/paths always take the original strict reader. For
        # a multiply-linked writable installed file also check actual alias
        # identity against the bounded protected resource domain.
        st = path.lstat()
        if (not st.st_mode & 0o022 or self.protected_file(path, st)
                or (lexical is not None and self.protected(lexical))):
            return hash_file(path, limit, capture=capture)
        return _hash_file(path, limit, installed=True, observed=file_sample_identity(st), capture=capture)


def host_identity():
    u = os.uname()
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    c.require(u.sysname == 'Darwin' and u.machine == 'arm64' and os.getuid() == os.geteuid() != 0,
              'approved nonroot Darwin arm64 required')
    c.require(str(home) == os.environ.get('HOME') and home.resolve(strict=True) == home, 'real HOME mismatch')
    return {'uname': list(u), 'uid': os.geteuid(), 'home': str(home),
            'home_identity': [home.stat().st_dev, home.stat().st_ino]}


def check_environment(expected_path):
    c.require(type(expected_path) is str and os.environ.get('PATH') == expected_path, 'PATH drift')
    c.require(all(Path(x).is_absolute() for x in expected_path.split(os.pathsep)), 'unsafe PATH component')
    # Presence only: do not inspect or report credential/selector values.
    c.require(not any(k.upper().startswith(FORBIDDEN_PREFIX) for k in os.environ), 'ambient selector present')


def verify_source(source):
    """OS-only byte/file-set check before launching the exact original G05."""
    c.dir_identity(source)
    path = source/'MANIFEST.sha256'
    c.require(path.resolve(strict=True)==path and path.is_file() and not path.is_symlink() and path.stat().st_size<=256*1024, 'unsafe source manifest')
    raw = path.read_bytes()
    c.require(hash_file(path,256*1024)==hashlib.sha256(raw).hexdigest(), 'source manifest drift')
    c.require(len(raw) <= 256*1024 and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==MANIFEST_BLOB,
              'wrong source manifest')
    expected = {}
    for line in raw.decode('utf-8').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  \./([A-Za-z0-9_./-]+)', line)
        c.require(m is not None, 'bad manifest row')
        name = m[2]
        c.require(not any(x in ('','.','..','.git') for x in name.split('/')) and name not in expected, 'bad manifest path')
        expected[name] = m[1]
    c.require(len(expected)==442, 'wrong source count')
    actual = set()
    dirs = {str(parent) for name in expected for parent in Path(name).parents if str(parent)!='.'}
    c.require((source/'.git').is_dir() and not (source/'.git').is_symlink(), 'not dedicated checkout')
    for root, names, files in os.walk(source, followlinks=False):
        parent = Path(root)
        if parent == source and '.git' in names:
            names.remove('.git')
        for name in names:
            p = parent/name
            c.require(not p.is_symlink() and str(p.relative_to(source)) in dirs, 'unexpected source directory')
        for name in files:
            p = parent/name
            rel = str(p.relative_to(source))
            if rel == 'MANIFEST.sha256':
                c.require(not p.is_symlink(), 'manifest symlink')
                continue
            c.require(rel in expected and hash_file(p)==expected[rel], 'source drift or unexpected file')
            actual.add(rel)
    c.require(actual==set(expected), 'source closure mismatch')
    return hashlib.sha256(raw).hexdigest()


def legacy_inventory(root):
    """Private metadata only; absence now NEVER establishes historical safety."""
    c.dir_identity(root)
    def entry(p):
        if not os.path.lexists(p):
            return {'kind':'ABSENT'}
        st=p.lstat()
        kind='DIR' if stat.S_ISDIR(st.st_mode) else 'FILE' if stat.S_ISREG(st.st_mode) else 'OTHER'
        return {'kind':kind,'device':st.st_dev,'inode':st.st_ino,'size':st.st_size,'mtime_ns':st.st_mtime_ns}
    result={}
    for rel in LEGACY_NAMES:
        p=root/rel
        # A missing intermediate path is evidence of absence at check time;
        # never follow a redirected private/history directory.
        for parent in p.parents:
            if parent==root:
                break
            if os.path.lexists(parent):
                c.dir_identity(parent)
        value=entry(p)
        if value['kind']=='DIR':
            c.dir_identity(p)
            value['entries']={q.name:entry(q) for q in sorted(p.iterdir())}
        result[rel]=value
    return result


def verify_startup_directory(path, expected, reader=None):
    """Bound, non-executing check of startup selectors in a selected import root.

    Known reviewed .pth and source customization files are allowed by exact
    digest. Other importable forms (packages, bytecode, native extensions,
    links) are not part of this narrow qualified startup model.
    """
    c.require(type(expected) is dict and path.is_absolute() and path.resolve(strict=True)==path
              and path.is_dir(), 'bad selected startup directory')
    reader = hash_file if reader is None else reader
    actual={}
    for q in path.iterdir():
        name=q.name
        if any(name==module or name.startswith(module+'.') for module in ('sitecustomize','usercustomize')):
            c.require(name in ('sitecustomize.py','usercustomize.py'), 'unqualified customization form')
        elif not name.endswith('.pth'):
            continue
        c.require(name in expected, 'startup selector drift')
        actual[name]=reader(q,2*1024**2)
    c.require(actual==expected, 'startup selector drift')


def mixed_directory_identities(root):
    return {name:c.dir_identity(root/name) for name in ('','.git','py-direct','py-direct/src')}


# Rev1.6: narrow, offline-verifiable Homebrew startup profile. No launch here.
BREW_ROOT = Path('/opt/homebrew')
MAC_LIBRARY_SITE = Path('/Library/Python/3.14/site-packages')
BREW_PROFILE = 'homebrew-python3.14.7-pipenv2026.7.1'
BREW_SELECTOR_HASHES = {
    'sitecustomize.py': 'cbf9d8d0f07943b63ed5e5983e2b33d91fadc54251e66df7eb7c31f1b816b5d6',
    'distutils-precedence.pth': '2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224',
    'homebrew_deps.pth': 'bc44ac0adf4ae1932ff005ab5cb4ccc98d61796441b10f0566c01d9da58d723e',
}


def brew_layout():
    cellar = BREW_ROOT/'Cellar/python@3.14/3.14.7'
    framework = cellar/'Frameworks/Python.framework/Versions/3.14'
    pipenv = BREW_ROOT/'Cellar/pipenv/2026.7.1/libexec'
    return cellar, framework, pipenv


def startup_path(value):
    c.require(type(value) is str and value.startswith('/') and str(Path(value)) == value
              and '..' not in Path(value).parts and value != '/', 'noncanonical startup spelling')
    return Path(value)


def approved_brew_link(path, raw):
    """Only the named layout aliases; exact observed raw hops are separately pinned."""
    cellar, framework, pipenv = brew_layout()
    target = Path(os.path.normpath(str(path.parent/raw)))
    framework_site = framework/'lib/python3.14/site-packages'
    cellar_site = cellar/'lib/python3.14/site-packages'
    global_site = BREW_ROOT/'lib/python3.14/site-packages'
    fixed = {pipenv/'lib64': pipenv/'lib', framework_site: cellar_site,
             BREW_ROOT/'opt/python@3.14': cellar, cellar_site: global_site,
             global_site: cellar_site}
    if path in fixed:
        return target == fixed[path]
    for formula in ('certifi', 'python-tk@3.14', 'python-gdbm@3.14'):
        root = BREW_ROOT/'Cellar'/formula
        if path == BREW_ROOT/'opt'/formula:
            return target.parent == root and bool(re.fullmatch(r'[0-9][A-Za-z0-9._-]*', target.name))
    return False


def startup_directory_trace(path, scope=None):
    """Pin physical directory identities and every raw hop, including absent tails.

    Called only for bounded, separately approved startup inputs. This is not a
    race-free sandbox. No selector code or interpreter is executed.
    """
    scope = InstalledInputScope() if scope is None else scope
    path = startup_path(str(path))
    todo = list(path.parts[1:]); current = Path('/'); chain = []; links = 0
    def metadata(st):
        return [st.st_dev, st.st_ino, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)]
    def directory(p, st):
        c.require(stat.S_ISDIR(st.st_mode), 'unsafe startup directory')
        if scope.protected(p):
            c.require(st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022,
                      'unsafe protected startup directory')
        chain.append([str(p), 'directory', metadata(st)])
    directory(current, current.lstat())
    while todo:
        c.require(len(chain) < 256, 'startup link chain too long')
        part = todo.pop(0)
        if part == '.': continue
        if part == '..':
            c.require(current != Path('/'), 'startup alias escapes root')
            current = current.parent; continue
        q = current/part
        try:
            st = q.lstat()
        except FileNotFoundError:
            c.require(not os.path.lexists(path), 'startup presence drift')
            return {'resolved': None, 'chain': chain, 'missing': str(q)}
        if stat.S_ISLNK(st.st_mode):
            links += 1; raw = os.readlink(q)
            c.require(links <= 24 and approved_brew_link(q, raw), 'unapproved startup alias')
            if scope.protected(q):
                c.require(st.st_uid in (0, os.geteuid()), 'untrusted protected startup alias owner')
            # A link to an absent target is not an approved absent optional root.
            try:
                real = q.resolve(strict=True)
            except (OSError, RuntimeError) as e:
                raise ValueError('dangling or looped startup alias') from e
            c.require(real.is_dir() and real.is_relative_to(BREW_ROOT), 'startup alias escapes Homebrew')
            chain.append([str(q), 'link', metadata(st), raw])
            target = Path(raw)
            if target.is_absolute():
                current = Path('/'); todo = list(target.parts[1:]) + todo
            else:
                todo = list(target.parts) + todo
        else:
            directory(q, st); current = q
    c.require(path.resolve(strict=True) == current, 'startup path changed while checking')
    return {'resolved': str(current), 'chain': chain, 'missing': None}


def startup_trace_identity(trace, scope):
    """Retain raw metadata in the profile, compare installed path identity only."""
    c.require(type(trace) is dict and set(trace) == {'resolved','chain','missing'}
              and type(trace['chain']) is list, 'invalid startup trace')
    chain = []
    for row in trace['chain']:
        c.require(type(row) is list and len(row) in (3,4)
                  and row[1] in ('directory','link')
                  and len(row) == (4 if row[1]=='link' else 3)
                  and type(row[2]) is list and len(row[2]) == 5
                  and all(type(x) is int and x >= 0 for x in row[2]),
                  'invalid startup trace row')
        q = Path(row[0])
        c.require(str(q)==row[0] and q.is_absolute(), 'invalid startup trace path')
        metadata = row[2] if scope.protected(q) else row[2][:2]
        chain.append([row[0],row[1],metadata,*row[3:]])
    return {'resolved':trace['resolved'],'missing':trace['missing'],'chain':chain}


def verify_homebrew_startup(inputs, paths, pins, scope=None):
    """Exact reviewed profile only. Private qualification must separately establish
    necessary startup effects and source/cache provenance; not dynamic graph proof.
    """
    scope = InstalledInputScope() if scope is None else scope
    profile = inputs['homebrew_startup']
    c.require(type(profile) is dict and set(profile) == {'design', 'kind', 'directories', 'contexts', 'sources', 'caches'}
              and profile['design'] == c.DESIGN and profile['kind'] == BREW_PROFILE,
              'unsupported Homebrew startup profile')
    for key in ('directories','contexts','sources','caches'):
        c.require(type(profile[key]) is dict, 'invalid startup profile field')
    c.require('SETUPTOOLS_USE_DISTUTILS' not in os.environ, 'unqualified startup environment selector')
    # CPython site.check_enableusersite() also requires matching real and
    # effective process credentials. Do not infer user-site reachability
    # from the venv cfg alone. This exact Homebrew profile supports only
    # ordinary nonroot, matching-ID launches; legacy profiles stay unchanged.
    c.require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid(),
              'Homebrew user-site eligibility requires matching nonroot UID/GID')
    cellar, base, pipenv = brew_layout()
    base_exe = base/'bin/python3.14'; wrapper = pipenv/'bin/pipenv'
    c.require(paths.get('base_python') == base_exe and pins['base_python']['resolved'] == str(base_exe)
              and paths.get('pipenv_interpreter') == pipenv/'bin/python'
              and pins['pipenv']['resolved'] == str(wrapper), 'unqualified Homebrew executable layout')
    c.require(all(pins[r]['sha256'] == pins['base_python']['sha256'] for r in
                  ('service_python','s3_python','pipenv_interpreter')), 'unexpected Python executable bytes')
    c.require(pins['pipenv_interpreter']['resolved'] == str(base_exe), 'unexpected Pipenv interpreter')
    # Byte hashes do not bind permission bits. The exact launch chain must
    # not change the credentials that were just checked. Recheck resolved
    # file modes on every existing startup admission, with no execution.
    for role in ('base_python','service_python','s3_python','pipenv_interpreter','pipenv'):
        mode = Path(pins[role]['resolved']).lstat().st_mode
        c.require(stat.S_ISREG(mode) and not mode & (stat.S_ISUID | stat.S_ISGID),
                  'privilege-changing startup executable')
    # The exceptional profile must affirmatively bind the wrapper itself,
    # not merely a separately pinned interpreter beside a non-script file.
    c.require(scope.read(wrapper) == pins['pipenv']['sha256'], 'Pipenv wrapper bytes drift')
    with wrapper.open('rb') as stream:
        first = stream.readline(4097)
    c.require(first == b'#!' + str(paths['pipenv_interpreter']).encode('utf-8') + b'\n',
              'Homebrew wrapper requires exact absolute Python shebang')
    startup = inputs['startup']; archive_pins = inputs.get('startup_archives', {})
    c.require(type(startup) is dict and type(archive_pins) is dict, 'missing startup inventory')
    traces = profile['directories']; seen = {}; needed_dirs = set(); needed_roots = set(); needed_archives = set()
    def bound(q):
        name = str(q); needed_dirs.add(name)
        if name not in seen:
            c.require(name in traces, 'missing startup directory binding')
            current = startup_directory_trace(q, scope)
            c.require(startup_trace_identity(current, scope) == startup_trace_identity(traces[name], scope),
                      'startup directory/link identity drift')
            seen[name] = current
        resolved = seen[name]['resolved']
        return Path(resolved) if resolved is not None else None
    def root(q):
        name = str(q); needed_roots.add(name); real = bound(q)
        c.require(name in startup, 'missing startup selector inventory')
        c.require((real is None) == (startup[name] is None), 'startup root presence mismatch')
        return name
    def lib_roots(prefix):
        roots = []
        for libname in ('lib','lib64'):
            lib = prefix/libname; bound(lib)
            for suffix in ('python3.14','python3.14/site-packages','python3.14/lib-dynload'):
                roots.append(root(lib/suffix))
            archive = lib/'python314.zip'; needed_archives.add(str(archive))
            # This narrow profile does not qualify a selectable Python zip.
            c.require(str(archive) in archive_pins and archive_pins[str(archive)] is None
                      and not os.path.lexists(archive), 'unqualified startup archive')
        return roots
    base_roots = lib_roots(base)
    # opt prefix rewrites in the observed sitecustomize source.
    opt = BREW_ROOT/'opt/python@3.14'; bound(opt)
    opt_base = opt/'Frameworks/Python.framework/Versions/3.14'
    c.require(bound(opt) == cellar and bound(opt_base) == base, 'Homebrew opt selection drift')
    base_roots += lib_roots(opt_base)
    base_site = root(cellar/'lib/python3.14/site-packages')
    global_site = root(BREW_ROOT/'lib/python3.14/site-packages')
    lib_site = root(MAC_LIBRARY_SITE)
    home = Path(os.environ['HOME'])
    user_site = root(home/'Library/Python/3.14/lib/python/site-packages')
    local_site = root(home/'.local/lib/python3.14/site-packages')
    certifi = root(BREW_ROOT/'opt/certifi/lib/python3.14/site-packages')
    splits = [root(BREW_ROOT/'opt'/name/'libexec') for name in ('python-tk@3.14','python-gdbm@3.14')]
    wrapper_dir = root(wrapper.parent)
    # The exact observed aliases must still select their known physical endpoints.
    c.require(bound(pipenv/'lib64') == bound(pipenv/'lib') and bound(pipenv/'lib') is not None
              and bound(base/'lib/python3.14/site-packages') == bound(cellar/'lib/python3.14/site-packages')
              and bound(cellar/'lib/python3.14/site-packages') is not None, 'Homebrew alias endpoint mismatch')
    role_roots = {}; system_site = {}
    c.require(paths['service_python'].parent.parent != paths['s3_python'].parent.parent
              and all(not paths[r].parent.parent.is_relative_to(BREW_ROOT) for r in ('service_python','s3_python')),
              'service and S3 must remain separate real venvs')
    for role, cfgrole in (('service_python','service_pyvenv'),('s3_python','s3_pyvenv'),('pipenv_interpreter','pipenv_pyvenv')):
        executable = paths[role]; real = Path(pins[role]['resolved']); prefix = executable.parent.parent
        c.require(bound(prefix) == prefix and bound(executable.parent) == executable.parent,
                  'selected venv directory redirected')
        cfg = prefix/'pyvenv.cfg'
        c.require(paths.get(cfgrole) == cfg and scope.read(cfg,65536) == pins[cfgrole]['sha256'], 'selected venv cfg drift')
        for q in {executable.parent/'pyvenv.cfg', real.parent/'pyvenv.cfg', real.parent.parent/'pyvenv.cfg', base/'pyvenv.cfg'} - {cfg}:
            c.require(not os.path.lexists(q), 'alternate interpreter cfg')
        values = {}
        for line in cfg.read_text().splitlines():
            key, sep, value = line.partition('=')
            if sep: values.setdefault(key.strip().lower(), []).append(value.strip())
        keys = values.get('include-system-site-packages', [])
        c.require(keys in (['false'], ['true']) and (keys == ['false'] or role == 'pipenv_interpreter'),
                  'venv isolation required outside Pipenv wrapper')
        system_site[role] = keys == ['true']
        homes = values.get('home', [])
        c.require(len(homes) == 1, 'unqualified venv home')
        home_bin = startup_path(homes[0].strip())
        c.require(home_bin in (base/'bin', opt/'bin') and bound(home_bin) is not None,
                  'unqualified Homebrew venv home')
        c.require(not os.path.lexists(home_bin/'pyvenv.cfg'), 'alternate home cfg')
        if home_bin == opt/'bin':
            # Homebrew formula bin is versioned; its actual directory is bound.
            c.require(bound(home_bin).is_relative_to(cellar), 'Homebrew home escaped selected version')
        role_roots[role] = lib_roots(prefix)
    # Rev1.6: inventory does not imply that .pth files execute. Only the
    # explicitly supported site-processing stages below apply their effects.
    checked = {}; inventoried = set(); expected_homebrew_site = bound(base/'lib/python3.14')
    c.require(expected_homebrew_site is not None and startup[str(base/'lib/python3.14')].get('sitecustomize.py') == BREW_SELECTOR_HASHES['sitecustomize.py'],
              'missing reviewed Homebrew sitecustomize')
    c.require(startup[str(pipenv/'lib/python3.14/site-packages')].get('homebrew_deps.pth') == BREW_SELECTOR_HASHES['homebrew_deps.pth']
              and startup[str(pipenv/'lib/python3.14/site-packages')].get('distutils-precedence.pth') == BREW_SELECTOR_HASHES['distutils-precedence.pth'],
              'missing reviewed Pipenv startup selectors')
    def inventory(name):
        q = startup_path(name); root(q); actual = bound(q); expected = startup[name]
        if name in inventoried: return actual
        inventoried.add(name)
        if actual is None: return None
        c.require(type(expected) is dict, 'bad startup selector inventory')
        identity = tuple(seen[name]['chain'][-1][2][:2])
        if identity in checked:
            c.require(checked[identity] == expected, 'aliased selector inventory disagrees')
        else:
            verify_startup_directory(actual, expected, scope.read); checked[identity] = expected
        for file, sha in expected.items():
            st = (actual/file).lstat()
            if st.st_uid not in (0, os.geteuid()):
                c.require(not scope.protected_file(actual/file, st), 'untrusted protected startup selector owner')
            if file in ('sitecustomize.py','usercustomize.py'):
                c.require(file == 'sitecustomize.py' and sha == BREW_SELECTOR_HASHES[file]
                          and actual == expected_homebrew_site, 'unknown customization effect')
        return actual
    for name in sorted(needed_roots): inventory(name)
    c.require(set(archive_pins) == needed_archives, 'unexpected startup archive inventory')
    # The known customization rewrites Cellar site-packages to the global
    # spelling. Require the same physical endpoint; never assume a prefix
    # rewrite preserves selection when the actual directories differ.
    c.require(bound(Path(global_site)) == bound(Path(base_site)), 'Homebrew global site rewrite changes physical root')

    contexts = profile['contexts']; sources = profile['sources']; caches = profile['caches']; seen_caches = set()
    stdlib = [n for n in base_roots if not n.endswith('/site-packages')]
    common = stdlib + splits
    wanted = {'service': ('service_python', {'pytest','httpx2','uvicorn','mcp'}),
              'direct': ('service_python', {'pytest'}), 's3': ('s3_python', {'pytest'}),
              'pipenv': ('pipenv_interpreter', {'pipenv'})}
    c.require(set(contexts) == set(sources) == set(wanted), 'missing invocation-specific startup binding')
    def source_candidates(names, module):
        found = set()
        for name in names:
            actual = bound(Path(name))
            if actual is None: continue
            for q in actual.glob(module + '.*'):
                c.require(q.name == module+'.py', 'unqualified alternative startup source')
                found.add(q)
            pkg = actual/module
            if pkg.is_dir() or pkg.is_symlink():
                c.require(bound(pkg)==pkg, 'redirected startup package')
                init = pkg/'__init__.py'
                c.require(init.is_file(), 'unqualified namespace/startup package')
                c.require(not any(p.name!='__init__.py' for p in pkg.glob('__init__.*')), 'unqualified alternative package source')
                found.add(init)
        return found
    def source_at(ctx, module, names):
        c.require(type(sources[ctx]) is dict and module in sources[ctx], 'missing necessary startup source selections')
        pin = sources[ctx][module]
        c.require(type(pin) is dict and set(pin)=={'path','sha256'} and c.is_digest(pin['sha256']), 'invalid startup source pin')
        source = startup_path(pin['path'])
        if module == 'site':
            c.require(source == expected_homebrew_site/'site.py', 'unqualified base site source')
        c.require(source_candidates(names,module) == {source}, 'startup source missing, competing or changed at required stage')
        st = source.lstat()
        c.require((st.st_uid in (0, os.geteuid()) or not scope.protected_file(source, st))
                  and scope.read(source,2*1024**2) == pin['sha256'],
                  'startup source missing, competing or changed at required stage')
        return source

    def actions(name):
        # CPython 3.14.7 site.addpackage decodes utf-8-sig before recognizing
        # import prefixes. Reject undecodable text rather than guessing locale.
        actual = inventory(name)
        if actual is None: return []
        result = []
        for file, sha in sorted(startup[name].items()):
            if file in ('sitecustomize.py','usercustomize.py'): continue
            selector = actual/file
            c.require(not file.startswith('.') and not getattr(selector.lstat(), 'st_flags', 0) & getattr(stat, 'UF_HIDDEN', 0),
                      'hidden .pth processing is not qualified')
            raw = selector.read_bytes()
            c.require(hashlib.sha256(raw).hexdigest() == sha, 'startup selector bytes drift')
            try:
                lines = raw.decode('utf-8-sig', errors='strict').splitlines()
            except UnicodeDecodeError as exc:
                raise ValueError('unsupported .pth encoding') from exc
            for line in lines:
                if not line.strip() or line.startswith('#'): continue
                if line.startswith(('import ','import\t')):
                    c.require(file in ('distutils-precedence.pth','homebrew_deps.pth')
                              and sha == BREW_SELECTOR_HASHES[file], 'unqualified executable .pth effect')
                    if file == 'distutils-precedence.pth': result.append(('import','_distutils_hack'))
                    else:
                        c.require(actual == bound(pipenv/'lib/python3.14/site-packages') and inventory(certifi) is not None,
                                  'unqualified Homebrew dependency effect')
                        result.append(('addsitedir',certifi))
                    continue
                target = str(Path(os.path.normpath(str(Path(name)/line.rstrip()))))
                c.require(target in startup, 'unbound .pth target')
                inventory(target)
                result.append(('append',target))
        return result

    # The actual selected stdlib is the canonical framework path. Other
    # possible lexical roots can guard against competitors, but cannot
    # establish that a required source is reachable earlier in startup.
    initial_std = [str(base/'lib/python3.14'), str(base/'lib/python3.14/lib-dynload')]
    for name in stdlib:
        physical = bound(Path(name))
        c.require(physical is None or physical in {bound(Path(n)) for n in initial_std},
                  'ambiguous alternate stdlib root')
    base_sites = [n for n in base_roots if n.endswith('/site-packages')] + [base_site,global_site]

    for ctx, (role, modules) in wanted.items():
        initial = list(common) + list(role_roots[role])
        if role == 'pipenv_interpreter': initial += [wrapper_dir]
        if system_site[role]: initial += base_sites + [lib_site,user_site,local_site]
        required = set(initial)
        active = {n for n in initial_std if bound(Path(n)) is not None}
        executed_imports = set(); processing = set()
        prefix = paths[role].parent.parent
        venv_sites = [n for n in role_roots[role] if n.endswith('/site-packages')]
        primary_site = str(prefix/'lib/python3.14/site-packages')
        c.require(bound(Path(primary_site)) is not None, 'missing selected venv site')

        def append_target(target):
            physical = inventory(target)
            # System/user-site permission belongs only to the wrapper. A
            # plain .pth cannot quietly make the other venvs non-isolated.
            if not system_site[role]:
                local = Path(target).is_relative_to(prefix) and (physical is None or physical.is_relative_to(prefix))
                std = target in stdlib and (physical is None or physical in {bound(Path(n)) for n in initial_std})
                c.require(local or std, 'isolated venv .pth escapes selected roots')
            required.add(target)
            if physical is not None: active.add(target)
            # IMPORTANT: a plain path append does not process its .pth files.

        def addsite(group):
            present = [n for n in dict.fromkeys(group) if inventory(n) is not None]
            if not present: return
            physical = inventory(present[0])
            c.require(all(inventory(n) == physical for n in present), 'ambiguous alternate site directory')
            c.require(physical not in processing, 'recursive startup addsitedir effect')
            processing.add(physical)
            try:
                # Alias-equivalent lexical site roots must have equivalent
                # ordered effects (including the physical relative target).
                sequences = [actions(n) for n in present]
                def effects(seq):
                    return [(kind, inventory(value) if kind in ('append','addsitedir') else value) for kind,value in seq]
                c.require(all(effects(seq)==effects(sequences[0]) for seq in sequences), 'ambiguous aliased .pth effect')
                required.update(group); active.update(present)
                for i, (kind, value) in enumerate(sequences[0]):
                    if kind == 'append':
                        for seq in sequences: append_target(seq[i][1])
                    elif kind == 'addsitedir':
                        c.require(role == 'pipenv_interpreter', 'isolated venv unexpected dependency addsitedir')
                        addsite([value])
                    else:
                        # The known distutils hook executes at this exact
                        # ordered stage, before later certifi/user/global roots.
                        source_at(ctx,value,active)
                        executed_imports.add(value)
            finally:
                processing.remove(physical)

        # site.venv adds the selected venv site first; the subsequent main
        # pass adds usersite (only in the wrapper), then venv/base sites.
        # Treat the alternate macOS user/global candidates conservatively;
        # they cannot satisfy required earlier imports merely by being pinned.
        addsite(venv_sites)
        if system_site[role]: addsite([user_site])
        addsite(venv_sites)
        if system_site[role]:
            # /Library and .local are optional candidate roots, not assumed
            # to be active in this framework Python. Unknown effects there
            # are refused until separately supported by an exact profile.
            for optional in (lib_site,local_site):
                c.require(not startup[optional] or not any(n.endswith('.pth') for n in startup[optional]),
                          'ambiguous optional site processing')
            addsite([n for n in base_sites if n != global_site])
        # The reviewed sitecustomize source must be reachable before its
        # own path rewrite/addsitedir and split-module append effects.
        source_at(ctx,'sitecustomize',active)
        if system_site[role]: addsite([global_site])
        for name in splits:
            if inventory(name) is not None: active.add(name)
        if role == 'pipenv_interpreter' and inventory(wrapper_dir) is not None: active.add(wrapper_dir)
        names = contexts[ctx]
        c.require(type(names) is list and all(type(n) is str for n in names)
                  and len(names) == len(set(names)) and set(names) == required,
                  'incomplete or unexpected invocation root inventory')
        modules = modules | executed_imports | {'site','sitecustomize'}
        if ctx == 'pipenv' and certifi in required: modules.add('certifi')
        c.require(type(sources[ctx]) is dict and set(sources[ctx]) == modules,
                  'missing necessary startup source selections')
        for module in sorted(modules):
            # Both the reachable roots at this stage and the conservative
            # candidate set must select the same known source. Ambiguity is
            # rejected rather than using an arbitrary profile-supplied order.
            source = source_at(ctx,module,active)
            c.require(source_candidates(names,module) == {source}, 'competing startup source')
            cache_dir = source.parent/'__pycache__'
            if bound(cache_dir) is not None:
                c.require(bound(cache_dir)==cache_dir, 'redirected startup cache directory')
                for cache in cache_dir.glob(source.stem+'.*.pyc'):
                    name = str(cache); seen_caches.add(name)
                    st = cache.lstat()
                    c.require(name in caches and c.is_digest(caches[name])
                              and (st.st_uid in (0, os.geteuid()) or not scope.protected_file(cache, st))
                              and scope.read(cache,2*1024**2)==caches[name],
                              'unqualified startup bytecode cache')
        for module, pin_role in ({'pytest':'service_pytest','httpx2':'httpx2','uvicorn':'uvicorn','mcp':'mcp'} if ctx=='service' else
                                 {'pytest':'service_pytest'} if ctx=='direct' else {'pytest':'s3_pytest'} if ctx=='s3' else {}).items():
            c.require(sources[ctx][module]['path'] == str(paths[pin_role]) and sources[ctx][module]['sha256'] == pins[pin_role]['sha256'],
                      'selected package entry mismatch')
    c.require(set(startup) == inventoried, 'unrelated startup root')
    c.require(set(caches) == seen_caches, 'startup cache inventory drift')
    c.require(set(startup) == needed_roots and set(traces) == needed_dirs, 'unexpected startup inventory')


def verify_python_startup(inputs, paths, pins, scope=None):
    """Check selected venv/Pipenv startup paths and conventional base roots.

    Actual versions and additional effective import roots (including reviewed
    .pth import effects) must be qualified in the exact input envelope. This
    is not a proof of the complete dynamically loaded dependency graph.
    """
    scope = InstalledInputScope() if scope is None else scope
    if 'homebrew_startup' in inputs:
        return verify_homebrew_startup(inputs, paths, pins, scope)
    required=set()
    archives=set()
    selected_prefixes=set()
    cfg_roles={'service_python':'service_pyvenv','s3_python':'s3_pyvenv',
               'pipenv_interpreter':'pipenv_pyvenv'}
    for role,cfg_role in cfg_roles.items():
        if role not in paths:
            continue
        path=paths[role]; real=Path(pins[role]['resolved'])
        prefixes={path.parent.parent,real.parent.parent}
        for executable in (path,real):
            c.require(not os.path.lexists(executable.parent/'pyvenv.cfg'), 'executable-directory pyvenv.cfg not qualified')
        cfg_path=path.parent.parent/'pyvenv.cfg'
        if os.path.lexists(cfg_path):
            c.require(paths.get(cfg_role)==cfg_path, 'unbound interpreter pyvenv.cfg')
            cfg=cfg_path.read_text()
            c.require(len(cfg.encode('utf-8'))<=65536 and re.findall(r'(?im)^include-system-site-packages\s*=\s*(\S+)\s*$',cfg)==['false'], 'venv system site packages not disabled')
            homes=re.findall(r'(?im)^home\s*=\s*([^\r\n]+)',cfg)
            c.require(len(homes)<=1,'ambiguous venv home')
            if homes:
                home=Path(homes[0].strip())
                c.require(home.is_absolute() and home.is_dir(), 'unqualified venv home')
                prefixes.add(home.resolve(strict=True).parent)
        else:
            # A base interpreter can enable the actual user's site directory.
            # This DEV controller supports only the already selected isolated
            # venv launch form; do not infer user-site exclusion from a pin.
            c.require(False, 'missing selected pyvenv.cfg; nonvenv startup not qualified')
        selected_prefixes.update(prefixes)
        for prefix in prefixes:
            # Alternate base cfg must not silently change the selected prefix.
            other=prefix/'pyvenv.cfg'
            if other!=cfg_path:
                c.require(not os.path.lexists(other), 'unbound base pyvenv.cfg')
            for lib in (prefix/'lib',prefix/'lib64'):
                if not os.path.lexists(lib):
                    continue
                c.require(lib.resolve(strict=True)==lib and lib.is_dir(),'redirected Python lib root')
                for q in lib.iterdir():
                    if re.fullmatch(r'python[0-9]+\.zip',q.name):
                        archives.add(str(q))
                    elif re.fullmatch(r'python[0-9]+\.[0-9]+',q.name):
                        required.add(str(q))
                        for child in ('site-packages','lib-dynload'):
                            if os.path.lexists(q/child):required.add(str(q/child))
    # A shebang script's directory may be sys.path[0]. Fixed fixture cwd
    # contents are checked separately before the positive requests.
    if 'pipenv_interpreter' in paths:
        required.add(str(Path(pins['pipenv']['resolved']).parent))
    required.update(str(paths[r].parent.parent) for r in ('service_pytest','s3_pytest'))
    startup=inputs['startup']
    c.require(type(startup) is dict and required<=set(startup),'missing startup inventory')
    selected_sites=set()
    for site_dir,expected in startup.items():
        q=Path(site_dir)
        if expected is None:
            c.require(q.is_absolute() and not os.path.lexists(q),'new startup path')
        else:
            selected = site_dir in required or any(q.is_relative_to(p) for p in selected_prefixes)
            if selected:
                selected_sites.add(site_dir)
            verify_startup_directory(q, expected, scope.read if selected else hash_file)
    # Bind plain .pth path additions, including their current absence. Code
    # import lines require the separate reviewed source/effect qualification.
    selected_archives=set(archives)
    for site_dir,expected in startup.items():
        if expected is None:continue
        for name in expected:
            if not name.endswith('.pth'):continue
            raw=bytearray()
            reader=scope.read if site_dir in selected_sites else hash_file
            c.require(reader(Path(site_dir)/name,2*1024**2,capture=raw)==expected[name],
                      'startup selector drift')
            for line in raw.decode('utf-8').splitlines():
                if not line or line.startswith(('#','import ','import\t')):continue
                target=(Path(site_dir)/line.rstrip()).resolve(strict=False)
                c.require(str(target) in startup or str(target) in inputs.get('startup_archives',{}),'unbound .pth target')
                # A digest-bound archive explicitly named by an already
                # selected startup root is an installed input too. An extra
                # archive inventory entry alone does not select it.
                if site_dir in selected_sites and str(target) in inputs.get('startup_archives',{}):
                    selected_archives.add(str(target))
    approved=inputs.get('startup_archives',{})
    c.require(type(approved) is dict and archives<=set(approved),'unbound Python zip startup input')
    for name,expected in approved.items():
        q=Path(name)
        c.require(q.is_absolute(),'noncanonical startup archive')
        if expected is None:
            c.require(not os.path.lexists(q),'new startup archive')
        else:
            reader = scope.read if name in selected_archives else hash_file
            c.require(c.is_digest(expected) and reader(q)==expected,'startup archive drift')


def verify_go_ancestors(prepared):
    project=prepared/'workspace/go-project'
    c.require(project.resolve(strict=True)==project and project.is_dir(),'Go fixture root drift')
    # This fixed stdlib-only fixture has no workspace selection. Do not run
    # Go to discover a changed input, and do not modify the ancestor file.
    c.require(not any(os.path.lexists(parent/name) for parent in (project,*project.parents)
                      for name in ('go.work','go.work.sum')), 'unexpected Go ancestor workspace')


def selected_git_include_names(raw, config, home, configs):
    """Classify explicit literal includes in the already qualified inventory.

    Inspect only digest-checked bytes of selected configuration. Follow
    unconditional [include] edges only: a literal includeIf reference does
    not prove that its condition is active in the qualified Git context.
    Conditional-only targets (and their descendants) remain strict unless
    independently reachable from a selected root by unconditional edges.
    Actual-input qualification is still required. No Git execution, new
    file discovery, condition evaluation, or ambiguous syntax inference.
    """
    section = False
    continued = False
    for line in raw.decode('utf-8', errors='surrogateescape').split('\n'):
        line = line.rstrip('\r')
        tail = len(line) - len(line.rstrip('\\'))
        if continued or tail % 2:
            continued = bool(tail % 2)
            section = False
            continue
        line = line.strip(' \t')
        if not line or line.startswith(('#',';')):
            continue
        if line.startswith('['):
            section = re.fullmatch(r'\[\s*include\s*\][ \t]*(?:[;#].*)?',
                                   line, re.I) is not None
            continue
        if not section:
            continue
        match = re.fullmatch(r'path[ \t]*=[ \t]*(?:"([^"\\\x00]*)"|([^"\\#;\x00]+?))[ \t]*(?:[;#].*)?',
                             line, re.I)
        if match is None:
            continue
        value = match[1] if match[1] is not None else match[2].strip(' \t')
        if not value or any(ch in value for ch in ('\n','\r','\x00')):
            continue
        if value.startswith('~/'):
            target = home/value[2:]
        elif value.startswith(('~','%(')):
            # Do not resolve unqualified account/runtime-specific expansions.
            continue
        else:
            target = config.parent/value
        name = os.path.normpath(str(target))
        if name in configs:
            yield name


def verify_selected_git_configs(configs, defaults, home, scope):
    """Apply installed reader only to selected roots and their bound includes."""
    checked = set()
    pending = list(sorted(defaults))
    while pending:
        name = pending.pop()
        if name in checked:
            continue
        checked.add(name)
        p = Path(name)
        expected = configs[name]
        if expected is None:
            c.require(not os.path.lexists(p), 'new unqualified Git config')
            continue
        raw = bytearray()
        c.require(c.is_digest(expected) and scope.read(p,2*1024**2,capture=raw)==expected,
                  'Git config drift')
        pending.extend(n for n in selected_git_include_names(raw,p,home,configs) if n not in checked)
    # Additional unselected inventory rows retain their original validation.
    # The qualified input map alone must not manufacture an installed role.
    for name, expected in configs.items():
        if name in checked:
            continue
        p=Path(name)
        if expected is None:
            c.require(not os.path.lexists(p), 'new unqualified Git config')
        else:
            c.require(c.is_digest(expected) and hash_file(p,2*1024**2)==expected,'Git config drift')


def verify_pins(inputs, prepared, package_root=None, bundle_path=None):
    scope = InstalledInputScope(prepared, package_root, bundle_path)
    pins=inputs['pins']
    c.require(type(pins) is dict and REQUIRED_ROLES<=set(pins), 'missing selected source roles')
    paths={}
    for role, pin in pins.items():
        c.require(type(pin) is dict and set(pin)=={'path','resolved','sha256'} and c.is_digest(pin['sha256']), 'invalid source pin')
        path=Path(pin['path']); resolved=Path(pin['resolved'])
        c.require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent and path.resolve(strict=True)==resolved,
                  'selected path drift')
        selected = role in REQUIRED_ROLES | {'pipenv_interpreter','pipenv_pyvenv'}
        observed = scope.read(resolved, lexical=path) if selected else hash_file(resolved)
        c.require(observed==pin['sha256'], 'selected source bytes drift')
        if role in TOOL_ROLES or role=='pipenv_interpreter':
            c.require(os.access(path,os.X_OK), 'selected tool not executable')
        else:
            c.require(path==resolved, 'redirected non-tool input')
        paths[role]=path
    # Pin the actual interpreter of a selected Pipenv script, not only its wrapper.
    pipenv_resolved=Path(pins['pipenv']['resolved'])
    with pipenv_resolved.open('rb') as stream:
        first=stream.readline(4097)
    if first.startswith(b'#!'):
        c.require(len(first)<=4096 and first.endswith(b'\n'), 'invalid Pipenv shebang')
        interpreter=first[2:].strip().decode('utf-8')
        c.require(interpreter.startswith('/') and not any(x.isspace() for x in interpreter)
                  and Path(interpreter).name!='env' and paths.get('pipenv_interpreter')==Path(interpreter),
                  'unbound Pipenv interpreter')
    c.require(paths['s3_python']==prepared/'workspace/py-pipenv/.venv/bin/python', 'S3 moved')
    c.require(paths['s3_pyvenv']==paths['s3_python'].parent.parent/'pyvenv.cfg', 'S3 cfg mismatch')
    c.require(paths['service_pyvenv']==paths['service_python'].parent.parent/'pyvenv.cfg', 'service cfg mismatch')
    for role, python_role in (('service_pytest','service_python'),('s3_pytest','s3_python'),
                              ('httpx2','service_python'),('uvicorn','service_python'),('mcp','service_python')):
        c.require(paths[role].is_relative_to(paths[python_role].parent.parent), 'runtime package outside selected venv')
    verify_python_startup(inputs,paths,pins,scope)
    verify_go_ancestors(prepared)
    for role, package in (('service_pytest','pytest'),('s3_pytest','pytest'),('httpx2','httpx2'),('uvicorn','uvicorn'),('mcp','mcp')):
        c.require(paths[role].name=='__init__.py' and paths[role].parent.name==package, 'wrong package entry')
    tool_file=prepared/'private/mvp-exec-tools.json'
    expected_file=prepared/'workspace/py-direct/expected-venv.json'
    c.require(hash_file(tool_file,65536)==inputs['tools_sha256'] and hash_file(expected_file,65536)==inputs['expected_venv_sha256'], 'selected config bytes drift')
    tools=json.loads(tool_file.read_bytes())
    c.require(tools=={'executables':{'python':str(paths['service_python']), 'pipenv':str(paths['pipenv']), 'go':str(paths['go'])}}, 'selected tools mismatch')
    expected_venv=json.loads(expected_file.read_bytes())
    c.require(expected_venv=={'prefix':str(paths['service_python'].parent.parent),'invocation':str(paths['service_python'])}, 'direct venv expectation mismatch')
    c.require(shutil.which('git')==str(paths['git']), 'Git selection drift')
    # The product deliberately uses its fixed PATH rather than the ambient
    # setup PATH. Bind both selected tool identities; they need not coincide.
    actual_git=shutil.which('git',path=PRODUCT_GIT_PATH)
    c.require(type(actual_git) is str and actual_git==str(paths['product_git'])
              and Path(actual_git).resolve(strict=True)==Path(pins['product_git']['resolved']), 'product Git selection drift')
    # The separately qualified manifest names actual safe nonsecret Git
    # inputs; unknown standard config files must not be silently ignored.
    home=Path(os.environ['HOME'])
    defaults={str(p) for p in (home/'.gitconfig',home/'.config/git/config',Path('/etc/gitconfig'),Path('/usr/local/etc/gitconfig'),Path('/opt/homebrew/etc/gitconfig'),prepared/'source/.git/config')}
    configs=inputs['git_configs']
    systems=inputs['git_system_configs']
    c.require(type(systems) is dict and set(systems)=={'git','product_git'}
              and all(type(name) is str and Path(name).is_absolute() for name in systems.values()),'missing actual Git system config selection')
    defaults.update(systems.values())
    defaults.update(str(Path(pins[role]['resolved']).parent.parent/'etc/gitconfig') for role in ('git','product_git'))
    c.require(type(configs) is dict and defaults<=set(configs), 'missing Git config inventory')
    verify_selected_git_configs(configs, defaults, home, scope)
    c.require(not any(os.path.lexists(prepared/'source/.git'/name) for name in ('objects/info/alternates','commondir','gitdir')), 'redirected checkout Git metadata')
    return paths


def history_record(path,name,binding):
    value=c.read(path/name)
    c.require(set(value)=={'binding','raw'} and value['binding']==binding
              and type(value['raw']) is dict,'historical receipt missing or wrong run: '+name)
    return value['raw']


def original_preflight(path,start):
    pre=history_record(path,'preflight.json',c.run_binding(start))
    c.require(c.digest(pre)==start['preflight_sha256']
              and c.digest(pre['inputs'])==start['inputs_sha256']
              and pre['inputs_sha256']==start['inputs_sha256']
              and c.digest(pre['reconciled'])==start['prior_effects_sha256']
              and type(pre['prior_outputs']) is dict,'historical preflight binding mismatch')
    return pre


def archived_outputs(path,pre):
    root=path/'prior-generated';c.dir_identity(root)
    expected=pre['prior_outputs'];limits=f.generated_paths(*pre['inputs']['runtime'])
    c.require(set(expected)<=set(limits),'unknown preserved output')
    found={}
    allowed_dirs={str(parent) for name in expected for parent in Path(name).parents if str(parent)!='.'}
    for parent,dirs,files in os.walk(root,followlinks=False):
        p=Path(parent)
        for name in dirs:
            q=p/name;c.dir_identity(q);c.require(str(q.relative_to(root)) in allowed_dirs,'unexpected archived directory')
        for name in files:
            q=p/name;rel=str(q.relative_to(root))
            c.require(rel in expected,'unexpected archived output')
            _,actual,identity=f.file_identity(q,limits[rel])
            c.require(actual==expected[rel],'preserved generated output drift')
            found[rel]={'bytes':actual,'identity':list(identity[:2])}
    c.require(set(found)==set(expected),'preserved generated output missing')
    return found


def mixed_physical_effects(path,terminal,phase,binding):
    if phase!='MIXED':return None
    root=path/'mixed/workspace'
    actual={}
    for key,name in (('safe','safe.txt'),('started','native-started.marker'),('saw','native-saw-during.marker')):
        q=root/'py-direct'/name
        if os.path.lexists(q):
            raw,_,_=f.file_identity(q,64);actual[key]=raw.decode('ascii')
        else:actual[key]=None
    if terminal=='COMPLETED':
        c.require(actual=={'safe':'AFTER\n','started':'STARTED\n','saw':'SAW_DURING\n'},'MIXED final effects drift')
    else:
        c.require(actual==history_record(path,'mixed-failure-effects.json',binding),'MIXED failure effects drift')
    return actual


def collect_run_proof(path,start,terminal,phase):
    """Verify the necessary original proof chain, not the surviving file count.

    All inputs are immutable actual receipts, not generated replacement logs.
    This is called at original completion and again on later reuse. It does
    not execute product, reconstruct missing evidence, or attest descendants.
    """
    c.require(terminal in ('COMPLETED','FAILED') and phase in ('SIX','MIXED')
              and (terminal!='COMPLETED' or phase=='MIXED'),'not a known phase terminal')
    binding=c.run_binding(start);pre=original_preflight(path,start);files={}
    def wrapped(name):
        raw=history_record(path,name,binding);files[name]=c.digest({'binding':binding,'raw':raw});return raw
    def direct(name):
        row=c.read(path/name);c.require(row.get('binding')==binding,'wrong historical phase binding')
        files[name]=c.digest(row);return row
    def factual(name):
        value=wrapped(name).get('note');c.require(type(value) is str and 20<=len(value)<=2000 and value!='CONTINUE','missing factual note')
    wrapped('preflight.json');factual('operator-note.json')
    c.require(direct('effect-intent.json')=={'binding':binding,'kind':'BEFORE_ANY_EFFECT'},'missing original intent')
    setup_hashes=[]
    for label,name in (('g05','setup-g05.json'),('git-init','setup-git.json'),
                       ('first-install-private','setup-private.json'),('first-install-mixed-private','setup-mixed-private.json')):
        setup=wrapped(name);cmd=wrapped(label+'.command.json')
        c.require(setup.get('status')=='PASS' and setup.get('evidence_sha256')==c.digest(cmd)
                  and type(cmd.get('returncode')) is int and cmd['returncode']==0,'setup command receipt mismatch')
        for ext in ('stdout','stderr'):
            log=label+'.'+ext;h=hash_file(path/log,2*1024**2)
            c.require(h==cmd.get(ext+'_sha256'),'original setup log drift');files[log]=h
        if label.startswith('first-install-'):
            identity=wrapped(label+'-identity.json')
            stage='SIX' if label=='first-install-private' else 'MIXED'
            c.require(setup.get('identity_sha256')==c.digest(identity) and identity.get('command_sha256')==c.digest(cmd)
                      and identity.get('phase')==stage,'original first-install identity binding mismatch')
            # Preserve original physical state, not a same-shaped substitute.
            private=path/('private' if stage=='SIX' else 'mixed/private')
            c.require(identity.get('identity')==private_state_identity(private,pre['inputs']['tools_sha256'],allow_git=stage=='MIXED'), 'historical private state identity drift')
        setup_hashes.append(c.digest(setup))
    git=wrapped('mixed-git-input.json')
    c.require(hash_file(path/'mixed/workspace/.git/config',65536)==git.get('config_sha256'),'historical mixed Git config drift')
    setup_hash=c.digest({'g05':setup_hashes[0],'git':setup_hashes[1],'install':setup_hashes[2:]})
    six_end=wrapped('client-terminal.json');six_start=wrapped('client-start.json')
    c.require(six_start.get('head')==c.HEAD and six_start.get('tree')==c.TREE
              and six_start.get('expires_epoch')==start['expires_epoch'] and six_end.get('listener_stopped') is True,'SIX original terminal mismatch')
    if phase=='MIXED':
        c.require(six_end.get('terminal')=='COMPLETED' and six_end.get('observed_success_count')==18,'missing completed SIX')
        six_names=c.SIX_FILES
    else:
        count=six_end.get('observed_success_count')
        c.require(six_end.get('terminal')=='FAILED' and type(count) is int and 0<=count<18,'missing known SIX failure')
        names=[f'{route}-S{i}.json' for i in range(1,7) for route in ('Direct','REST','MCP')]
        six_names={'client-start.json','client-terminal.json'}|set(names[:count+1])
    c.require({q.name for q in path.iterdir() if q.name.startswith(('Direct-','REST-','MCP-'))}==set(six_names)-{'client-start.json','client-terminal.json'},'SIX receipt set drift')
    for name in six_names:wrapped(name)
    six_hashes={name:files[name] for name in six_names}
    def phase_chain(stage,expected):
        tag=stage.lower();factual('before-'+tag+'.json')
        entry=direct(tag+'-entry.json')
        c.require(entry==dict({'binding':binding},**expected),'historical phase entry drift')
        dispatch=direct(tag+'-dispatch.json'); worker=wrapped(tag+'-worker-start.json');proc=wrapped(tag+'-process.json')
        c.require(dispatch.get('entry_sha256')==c.digest(entry) and dispatch.get('phase')==stage
                  and worker.get('phase')==stage and type(worker.get('pid')) is int and worker['pid']>0
                  and type(proc.get('returncode')) is int and proc['returncode']==0,'historical phase execution witness mismatch')
    phase_chain('SIX',{'setup_sha256':setup_hash})
    if phase=='MIXED':
        mixed_start=wrapped('mixed-start.json');mixed_end=wrapped('mixed-terminal.json')
        c.require(mixed_start.get('head')==c.HEAD and mixed_start.get('tree')==c.TREE
                  and mixed_start.get('expires_epoch')==start['expires_epoch'] and mixed_start.get('six_receipt_hashes')==six_hashes
                  and mixed_end.get('terminal')==terminal and mixed_end.get('service_closed') is True,'historical MIXED terminal mismatch')
        phase_chain('MIXED',{'six_hashes':six_hashes})
        if terminal=='COMPLETED':
            c.require(mixed_end.get('phases')==['before','during','after'] and mixed_end.get('overlap_witnessed') is True,'MIXED completion witness missing')
            names=c.MIXED_FILES
        else:
            c.require(mixed_end.get('native_s1')=='OBSERVED_FAILURE' and mixed_end.get('error_class') is None,'MIXED ordinary failure witness missing')
            names=mixed_failure_names(mixed_end.get('phases'))
        c.require({q.name for q in path.iterdir()}&(c.MIXED_FILES|{'mixed-native-error.json','mixed-failure-effects.json'})==set(names),'MIXED receipt set drift')
        for name in names:wrapped(name)
        evidence=c.digest({name:files[name] for name in names})
    else:evidence=c.digest(six_hashes)
    post=wrapped('post-effects.json')
    c.require(post.get('terminal')==terminal and type(post.get('outputs')) is dict
              and type(post.get('operator_note')) is str and 20<=len(post['operator_note'])<=2000,'historical effects missing')
    return {'terminal':terminal,'phase':phase,'files':files,'prior_generated':archived_outputs(path,pre),
            'mixed_physical_effects':mixed_physical_effects(path,terminal,phase,binding),
            'evidence_sha256':evidence,'post_effects_sha256':c.digest(post)}


def verified_seal(path,start,entry,end=None):
    c.require('EFFECTS' in entry and 'SEALED' in entry,'missing retained original run proof')
    proof=c.read(path/'run-proof.json');raw=proof['raw'];binding=c.run_binding(start)
    c.require(proof=={'binding':binding,'raw':collect_run_proof(path,start,raw['terminal'],raw['phase'])},'historical sealed proof drift')
    if end is not None:
        c.require(end.get('proof_sha256')==c.digest(proof) and end.get('effects_sha256')==raw['post_effects_sha256']
                  and end.get('evidence_sha256')==raw['evidence_sha256'] and end.get('terminal')==raw['terminal']
                  and end.get('phase')==raw['phase'],'historical terminal/proof digest mismatch')
    return proof,history_record(path,'post-effects.json',binding)


def no_effect_proof(path,start,entry):
    c.require('EFFECTS' not in entry and 'SEALED' not in entry,'prior effects may have started')
    allowed={'start.json','preflight.json','operator-note.json','terminal.json','reconciliation.json'}
    c.require({q.name for q in path.iterdir()}<=allowed,'unexpected pre-effect evidence')
    pre=original_preflight(path,start)
    if os.path.lexists(path/'operator-note.json'):history_record(path,'operator-note.json',c.run_binding(start))
    return pre['prior_outputs']


def history(coordinator, initial_outputs, *, unresolved_last=None):
    """Chronological ledger plus original proof closure; no surviving-only inference."""
    entries=c.ledger_inventory(coordinator);reconciled={};outputs=initial_outputs
    for rid,entry in entries.items():
        p=coordinator/'runs'/rid;start=c.read_start(p);pre=original_preflight(p,start)
        c.require(pre['reconciled']==reconciled and pre['prior_outputs']==outputs,'historical ledger gap or fork')
        end=c.read(p/'terminal.json') if 'TERMINAL' in entry else None
        if rid==unresolved_last:
            c.require(rid==next(reversed(entries)) and 'RECONCILED' not in entry
                      and (end is None or end['terminal']=='UNKNOWN'),'not the unresolved last run')
            return reconciled,outputs
        if 'RECONCILED' in entry:
            resolution=c.resolution_record(p,start,entry);raw=resolution['raw']
            c.require(raw.get('original_preflight_sha256')==start['preflight_sha256']
                      and raw.get('inputs_sha256')==start['inputs_sha256']
                      and c.is_digest(raw.get('reconciliation_session_sha256'))
                      and type(raw.get('operator_note')) is str and 20<=len(raw['operator_note'])<=2000,'reconciliation authority/evidence drift')
            if raw['kind']=='PROVEN_PRE_EFFECT_NO_START':
                c.require(raw.get('proof_sha256') is None and raw['outputs']==no_effect_proof(p,start,entry),'pre-effect reconciliation drift')
            else:
                proof,post=verified_seal(p,start,entry)
                c.require(end is None and raw.get('proof_sha256')==c.digest(proof) and raw['outputs']==post['outputs'],'sealed outcome reconciliation drift')
            reconciled[rid]={'terminal_sha256':c.digest(end) if end is not None else None,
                'effects_sha256':c.digest(raw),'reconciliation_sha256':c.digest(resolution)}
            outputs=raw['outputs']
        else:
            if end is None:raise FileNotFoundError('unresolved historical run')
            c.require(end['terminal'] in ('COMPLETED','FAILED'),'unknown historical run')
            proof,post=verified_seal(p,start,entry,end)
            reconciled[rid]={'terminal_sha256':c.digest(end),'effects_sha256':c.digest(post)}
            outputs=post['outputs']
    c.require(unresolved_last is None,'unresolved run not found')
    return reconciled,outputs


def reconcile_prior(adapter,run_id):
    """Manual append-only reconciliation of positive original proof only.

    No effects marker (both independently retained ledger and run record),
    or a completed original proof sealed before an interrupted final receipt.
    Anything else stays unresolved. Never writes original start/terminal,
    never executes a tool, never claims descendant cleanup or legacy safety.
    """
    adapter.check_immutable()
    coordinator=adapter.coordinator
    with c.coordinator_lock(coordinator) as domain:
        adapter.check_immutable();entries=c.ledger_inventory(coordinator)
        _,previous=history(coordinator,adapter.bundle['legacy']['initial_outputs'],unresolved_last=run_id)
        entry=entries[run_id];path=coordinator/'runs'/run_id;start=c.read_start(path)
        end=c.read(path/'terminal.json') if 'TERMINAL' in entry else None
        c.require(start['inputs_sha256']==adapter.session['inputs_sha256'],'changed reconciliation inputs')
        if 'EFFECTS' not in entry:
            outputs=no_effect_proof(path,start,entry);kind='PROVEN_PRE_EFFECT_NO_START';proof_sha=None
            c.require(outputs==previous,'prior effects mismatch')
        else:
            c.require(end is None,'unknown effectful terminal not automatically reconciled')
            proof,post=verified_seal(path,start,entry);outputs=post['outputs'];kind='ORIGINAL_SEALED_KNOWN_OUTCOME';proof_sha=c.digest(proof)
        def check_outputs():
            adapter.check_immutable()
            current=f.inspect_workspace(adapter.prepared/'workspace',adapter.inputs['expected_venv_sha256'],tuple(adapter.inputs['runtime']))
            c.require(current==outputs and c.ledger_inventory(coordinator)==entries,'current effects/ledger drift')
        check_outputs()
        factual=note('Record actual positive original reconciliation facts and current absence of interference (or stop): ')
        check_outputs()
        value={'binding':c.run_binding(start),'raw':{'kind':kind,'original_terminal_sha256':c.digest(end) if end is not None else None,
            'original_start_sha256':c.digest(start),'original_preflight_sha256':start['preflight_sha256'],
            'inputs_sha256':start['inputs_sha256'],'reconciliation_session_sha256':c.digest(adapter.session),
            'proof_sha256':proof_sha,'outputs':outputs,'operator_note':factual}}
        c.save(path/'reconciliation.json',value)
        c.append_journal(coordinator,domain,run_id,'RECONCILED',c.digest(value),c.dir_identity(path))
        history(coordinator,adapter.bundle['legacy']['initial_outputs'])
    return kind


def note(prompt):
    c.require(sys.stdin.isatty(), 'personal operator input required')
    value=input(prompt).strip()
    c.require(20<=len(value)<=2000 and value!='CONTINUE', 'substantive factual note required')
    return value


def private_state_identity(path,tools_sha,*,fresh=False,allow_git=False):
    root=c.dir_identity(path)
    state=c.dir_identity(path/'exec-state')
    def file_id(p):
        fd=c.open_private(p,os.O_RDONLY)
        try:
            st=os.fstat(fd)
            return [st.st_dev,st.st_ino]
        finally:os.close(fd)
    names={p.name for p in path.iterdir()}
    required={'mvp-exec-tools.json','exec-state'}
    c.require(required<=names<=required|({'git-state'} if allow_git and not fresh else set())
              and hash_file(path/'mvp-exec-tools.json',65536)==tools_sha, 'phase private config drift')
    if 'git-state' in names:c.dir_identity(path/'git-state')
    if fresh:
        c.require({p.name for p in (path/'exec-state').iterdir()}=={'owner.lock'}, 'phase state not fresh')
    return {'private':root,'config':file_id(path/'mvp-exec-tools.json'),
            'state':state,'lock':file_id(path/'exec-state/owner.lock')}


class LocalAdapter:
    def __init__(self, prepared, coordinator, bundle, bundle_sha, package_root, package_sha, bundle_path=None):
        # A must separately bind actual reviewed evidence and Owner session.
        # A local file/hash is not a signature or actual authority by itself.
        c.require(type(bundle) is dict and set(bundle)=={'session','inputs','owner','qualification','legacy'}
                  and c.digest(bundle)==bundle_sha, 'exact approved private bundle required')
        self.prepared=prepared; self.coordinator=coordinator; self.bundle=bundle
        self.session=bundle['session']; self.inputs=bundle['inputs']; self.package_root=package_root; self.package_sha=package_sha
        c.require(coordinator==prepared/'rev15-control', 'one fixed coordinator for prepared resource domain')
        c.require(self.inputs['prepared_root']==str(prepared) and self.inputs['package_sha256']==package_sha, 'package/root mismatch')
        c.require(c.digest(self.inputs)==self.session['inputs_sha256'], 'input envelope mismatch')
        owner=bundle['owner']; qualification=bundle['qualification']; legacy=bundle['legacy']
        c.require(c.digest(owner)==self.session['owner_decision_sha256'] and c.digest(qualification)==self.session['qualification_sha256'], 'authority evidence mismatch')
        c.require(owner.get('decision')=='APPROVED_LOCAL_DEV_REPEATABLE_SESSION' and owner.get('risk_accepted') is True
                  and owner.get('inputs_sha256')==self.session['inputs_sha256'] and owner.get('host_sha256')==self.session['host_sha256']
                  and owner.get('expires_epoch')==self.session['expires_epoch'] and owner.get('qualification_sha256')==self.session['qualification_sha256']
                  and type(owner.get('approval_ref')) is str and owner['approval_ref'].startswith('https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#issuecomment-'), 'actual separately approved session record required')
        c.require(qualification.get('design')==c.DESIGN and qualification.get('head')==c.HEAD and qualification.get('tree')==c.TREE
                  and qualification.get('package_sha256')==package_sha and qualification.get('inputs_sha256')==self.session['inputs_sha256']
                  and all(type(qualification.get(k)) is str and qualification[k].startswith('https://github.com/chinanjjohn2012/mac-file-gateway/pull/119#pullrequestreview-') for k in ('standards','spec'))
                  and qualification['standards']!=qualification['spec'], 'actual consolidated qualification record required')
        c.require(c.digest(legacy)==self.inputs['legacy_sha256'] and legacy.get('disposition') in ('VERIFIED_PRE_NATIVE_NO_INIT','KNOWN_TERMINAL_COMPATIBLE')
                  and type(legacy.get('evidence_refs')) is list and bool(legacy['evidence_refs']) and type(legacy.get('initial_outputs')) is dict,
                  'legacy effects unresolved')
        c.require(self.session.get('design')==c.DESIGN, 'source/contract mismatch')
        self.bundle_sha=bundle_sha
        self.bundle_path=bundle_path
        self.note=None; self.paths=None; self.control=None; self.package_check=None

    def check_immutable(self):
        c.require(c.digest(self.bundle)==self.bundle_sha and self.inputs is self.bundle['inputs']
                  and self.session is self.bundle['session'] and c.digest(self.inputs)==self.session['inputs_sha256'],
                  'private input/session envelope drift')
        if self.package_check is not None:
            self.package_check()
        c.require(c.digest(host_identity())==self.session['host_sha256'], 'host drift')
        c.valid_session(self.session,self.coordinator,int(time.time()))
        check_environment(self.inputs['path_env'])
        minimum=self.inputs['minimum_free_bytes']
        c.require(type(minimum) is int and minimum>=1024**3 and shutil.disk_usage(self.prepared).free>=minimum, 'insufficient disk')
        c.require(legacy_inventory(self.prepared)==self.bundle['legacy']['inventory'], 'legacy metadata drift')
        source_hash=verify_source(self.prepared/'source')
        c.require(source_hash==self.inputs['source_manifest_sha256'], 'source manifest identity mismatch')
        self.paths=verify_pins(self.inputs,self.prepared,self.package_root,self.bundle_path)
        c.require(hash_file(self.prepared/'private/mvp-exec-tools.json')==self.inputs['tools_sha256'], 'tool config drift')
        c.require(hash_file(self.prepared/'workspace/py-direct/expected-venv.json')==self.inputs['expected_venv_sha256'], 'venv expectation drift')

    def preflight(self):
        self.check_immutable()
        if self.note is None:
            self.note=note('Current facts: actual prior effects compatible, no interference, continuing consent, selected runtime/Git inputs checked. Record factual note (or stop): ')
        reconciled,outputs=history(self.coordinator,self.bundle['legacy']['initial_outputs'])
        return {**{k:self.session[k] for k in ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256')},
                'inputs':self.inputs,'legacy_effects_sha256':self.inputs['legacy_sha256'],
                'live_checks_sha256':c.digest({'note':self.note,'reconciled':reconciled}),
                'prior_outputs':outputs,'reconciled':reconciled}

    def bind_run(self, control, current):
        self.control=control
        c.save(control.path/'operator-note.json',{'binding':control.binding(),'raw':{'note':self.note}})

    def command(self, control, label, argv, cwd, env=None):
        control.reserve()
        # No shell, arbitrary command, acquisition or automated retry. Raw
        # stdout/stderr remain private. No kill on timeout; subsequent admission
        # checks the fixed budget. OS/resource caps are not guaranteed.
        out=control.path/(label+'.stdout'); err=control.path/(label+'.stderr')
        with out.open('xb') as stdout, err.open('xb') as stderr:
            result=subprocess.run([str(a) for a in argv],cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                                  stdout=stdout,stderr=stderr,check=False)
            for stream in (stdout,stderr):
                stream.flush(); os.fsync(stream.fileno())
        c.fsync_dir(control.path)
        evidence={'returncode':result.returncode,'stdout_sha256':hash_file(out,2*1024**2),
                  'stderr_sha256':hash_file(err,2*1024**2),'argv':list(map(str,argv)),'cwd':str(cwd)}
        c.save(control.path/(label+'.command.json'),{'binding':control.binding(),'raw':evidence})
        raw=out.read_bytes()
        c.require(hashlib.sha256(raw).hexdigest()==evidence['stdout_sha256'],'command output drift')
        return result.returncode,raw,evidence

    def g05(self,control):
        self.check_immutable()
        rc,raw,e=self.command(control,'g05',[self.paths['base_python'],'-B','-I','-S','tools/g05_ci_admission.py','--expected-head',c.HEAD],self.prepared/'source')
        required={f'G05_CHECKED_OUT_HEAD={c.HEAD}',f'G05_CHECKED_OUT_TREE={c.TREE}',
                  'G05_HEAD_BLOB_AND_EXEC_MODE=PASS count=443','G05_TRACKED_SHA256_MANIFEST=PASS count=442','G05_REPOSITORY_ADMISSION=PASS'}
        ok=rc==0 and required<=set(raw.decode('utf-8').splitlines())
        return {'status':'PASS' if ok else 'FAIL','evidence_sha256':c.digest(e)}

    def initialize_git(self,control):
        self.check_immutable()
        root=control.path/'mixed/workspace'
        c.require(not any(os.path.lexists(p/'.git') for p in (root,*root.parents)), 'existing or enclosing Git repo')
        template=control.path/'empty-git-template'; template.mkdir(mode=0o700)
        env=dict(os.environ,GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')
        rc,raw,e=self.command(control,'git-init',[self.paths['git'],'init','--quiet','--template='+str(template),str(root)],root,env)
        git=root/'.git'
        ok=rc==0 and git.is_dir() and not git.is_symlink() and not (git/'hooks').exists() and not (git/'objects/info/alternates').exists()
        if ok:
            cfg=(git/'config').read_text()
            ok=not re.search(r'(?im)^\s*(?:\[\s*(?!core\s*\])|worktree\s*=|hookspath\s*=|fsmonitor\s*=)',cfg)
        if ok:
            c.save(control.path/'mixed-git-input.json',{'binding':control.binding(),'raw':{'config_sha256':hash_file(git/'config',65536),'directories':mixed_directory_identities(root)}})
        return {'status':'PASS' if ok else 'FAIL','evidence_sha256':c.digest(e)}

    def private_identity(self,path,*,fresh=False,allow_git=False):
        return private_state_identity(path,self.inputs['tools_sha256'],fresh=fresh,allow_git=allow_git)

    def verify_private_state(self,control,phase,*,fresh=False):
        c.require(phase in ('SIX','MIXED'),'wrong private state phase')
        rel='private' if phase=='SIX' else 'mixed/private'
        name='first-install-'+rel.replace('/','-')+'-identity.json'
        original=raw_record(control,name)
        c.require(original.get('phase')==phase and original.get('identity')==self.private_identity(control.path/rel,fresh=fresh,allow_git=phase=='MIXED'), 'provisioned private state identity drift')

    def first_install(self,control,path):
        self.check_immutable()
        c.require(path in (control.path/'private',control.path/'mixed/private') and not os.path.lexists(path/'exec-state'), 'not fresh state')
        c.require({p.name for p in path.iterdir()}=={'mvp-exec-tools.json'}
                  and hash_file(path/'mvp-exec-tools.json',65536)==self.inputs['tools_sha256'], 'new private config drift')
        root_id=c.dir_identity(path)
        config_fd=c.open_private(path/'mvp-exec-tools.json',os.O_RDONLY)
        try:
            st=os.fstat(config_fd); config_id=[st.st_dev,st.st_ino]
        finally:os.close(config_fd)
        label='first-install-'+str(path.relative_to(control.path)).replace('/','-')
        rc,raw,e=self.command(control,label,
            [self.paths['service_python'],'-B','-I','-c',
             'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("tools.mvp_exec_first_install",run_name="__main__")',
             str(self.prepared/'source'),'--config-dir',path,'--confirm-first-install','--confirm-gateway-stopped'],self.prepared/'source')
        expected={'status':'first_install_provisioned','state':'exec-state','owner_lock':'owner.lock','exec_enabled':False,'native_command_executed':False}
        ok=rc==0 and json.loads(raw)==expected
        if not ok:
            return {'status':'FAIL','evidence_sha256':c.digest(e)}
        identity=self.private_identity(path,fresh=True)
        c.require(identity['private']==root_id and identity['config']==config_id,'private/config replaced during first install')
        evidence={'phase':'SIX' if path==control.path/'private' else 'MIXED','identity':identity,'command_sha256':c.digest(e)}
        c.save(control.path/(label+'-identity.json'),{'binding':control.binding(),'raw':evidence})
        return {'status':'PASS','evidence_sha256':c.digest(e),'identity_sha256':c.digest(evidence)}

    def verify_mixed_inputs(self,control,stage):
        # The caller supplies the expected stage from the actual fixed client
        # sequence, never from whatever safe.txt or markers happen to exist.
        stages={
            'INITIAL':(b'INITIAL\n',False,False,False),
            'BEFORE':(b'BEFORE\n',False,False,False),
            'OVERLAP_BEFORE':(b'BEFORE\n',True,False,True),
            'OVERLAP_DURING':(b'DURING\n',True,None,True),
            'DURING_COMPLETE':(b'DURING\n',True,True,True),
            'AFTER':(b'AFTER\n',True,True,True),
        }
        c.require(stage in stages,'unbound MIXED stage')
        safe,started,saw,allow_generated=stages[stage]
        root=control.path/'mixed/workspace'; git=root/'.git'
        bound=raw_record(control,'mixed-git-input.json')
        c.require(mixed_directory_identities(root)==bound['directories'], 'MIXED directory identity drift')
        c.require(hash_file(git/'config',65536)==bound['config_sha256']
                  and not any(os.path.lexists(git/n) for n in ('hooks','objects/info/alternates','commondir','gitdir')), 'MIXED Git drift')
        fixed={name:digest for name,digest in f.FIXED.items() if name.startswith('py-direct/')}
        fixed['py-direct/expected-venv.json']=self.inputs['expected_venv_sha256']
        fixed['py-direct/test_native_overlap.py']=f.OVERLAP
        fixed['py-direct/safe.txt']=hashlib.sha256(safe).hexdigest()
        if started: fixed['py-direct/native-started.marker']=hashlib.sha256(b'STARTED\n').hexdigest()
        saw_name='py-direct/native-saw-during.marker'
        if saw is True: fixed[saw_name]=hashlib.sha256(b'SAW_DURING\n').hexdigest()
        generated={}
        if allow_generated:
            runtime=tuple(self.inputs['runtime'])
            generated={name:limit for name,limit in f.generated_paths(*runtime).items() if name.startswith('py-direct/')}
            tag,_,version,_=runtime
            for name in (f'py-direct/__pycache__/test_native_overlap.{tag}-pytest-{version}.pyc',
                         f'py-direct/__pycache__/test_native_overlap.{tag}.pyc'):
                generated[name]=2*1024**2
        dirs={'py-direct','py-direct/src'}
        for name in generated:
            parent=Path(name).parent
            while parent!=Path('.'):
                dirs.add(str(parent));parent=parent.parent
        actual=set()
        def walk_error(exc):raise exc
        for parent,names,files in os.walk(root,followlinks=False,onerror=walk_error):
            p=Path(parent)
            if p==root and '.git' in names:names.remove('.git')
            for name in names:
                q=p/name;c.dir_identity(q)
                c.require(str(q.relative_to(root)) in dirs,'unexpected MIXED directory')
            for name in files:
                q=p/name;rel=str(q.relative_to(root))
                if rel in fixed:
                    _,data,_=f.file_identity(q,2*1024**2)
                    c.require(data['sha256']==fixed[rel],'MIXED fixture drift')
                    actual.add(rel)
                elif rel==saw_name and saw is None:
                    # Only while the original child is running: this exact
                    # marker may be absent or between exclusive create/write.
                    raw,_,_=f.file_identity(q,64)
                    c.require(raw in (b'',b'SAW_DURING\n'),'MIXED marker drift')
                elif rel in generated:
                    # Named cache outputs are not immutable inputs. The child
                    # may write them concurrently; verify bounded private file
                    # shape, not a fabricated stable hash during that write.
                    st=q.lstat()
                    c.require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                              and st.st_nlink==1 and not st.st_mode&0o022
                              and 0<=st.st_size<=generated[rel], 'unexpected MIXED generated output')
                else:
                    c.require(False,'MIXED fixture drift: unexpected entry')
        c.require(actual==set(fixed),'MIXED fixture incomplete')

    def verify_phase_inputs(self,control,phase):
        # Each phase uses only its own physically provisioned state.
        self.verify_private_state(control,phase,fresh=True)
        outputs=f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']))
        if phase=='SIX':
            c.require(outputs=={}, 'unexpected generated output before SIX')
        else:
            self.verify_mixed_inputs(control,'INITIAL')

    def verify_active_inputs(self,control,phase,*,fresh=False,mixed_stage=None):
        self.check_immutable()
        self.verify_private_state(control,phase,fresh=fresh)
        if phase=='SIX':
            c.require(mixed_stage is None,'MIXED stage on SIX admission')
            f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']))
        else:
            c.require(not fresh or mixed_stage=='INITIAL','wrong initial MIXED stage')
            self.verify_mixed_inputs(control,mixed_stage)
        control.reserve()

    def before_phase(self,control,phase):
        self.check_immutable(); self.verify_phase_inputs(control,phase); control.reserve()
        c.save(control.path/('before-'+phase.lower()+'.json'),{'binding':control.binding(),'raw':{'note':note('Current consent, inputs, no unresolved effects/interference before '+phase+': ')}})
        control.reserve()

    def post_effects(self,control,terminal):
        self.check_immutable(); control.reserve(0)
        outputs=f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']))
        value={'terminal':terminal,'outputs':outputs,'operator_note':note('Record observed terminal and compatible current effects (not descendant cleanup proof): ')}
        control.reserve(0)
        c.save(control.path/'post-effects.json',{'binding':control.binding(),'raw':value})
        proof=collect_run_proof(control.path,control.start,terminal,control.phase)
        control.seal_proof({'binding':control.binding(),'raw':proof})

    def after_phases(self,control):
        self.post_effects(control,'COMPLETED')

    def after_failure(self,control):
        self.post_effects(control,'FAILED')
