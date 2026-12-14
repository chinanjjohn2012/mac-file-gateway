"""Rev1.8 trusted-toolchain DEV adapter; NO current native grant.

Trusted operator/approved same-UID model, not a sandbox. A must bind actual
private evidence and separately qualified package/session before use. All
live execution here is future, personally initiated; tests trap subprocess.
"""
from __future__ import annotations

import fcntl
import hashlib
import math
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
from contextlib import contextmanager

import repeatable_dev_control as c
import repeatable_dev_fixtures as f
from repeatable_dev_workflow import raw_record, mixed_failure_names

MANIFEST_BLOB = '83fd4ec0a2189e037c8143121d9c445de95d80c4'
REQUIRED_ROLES = {'base_python', 'service_python', 'pipenv', 'go', 'git', 's3_python',
                  'product_git', 'service_pyvenv', 's3_pyvenv', 'service_pytest', 's3_pytest',
                  'httpx2', 'uvicorn', 'mcp', 'pipenv_interpreter', 'pipenv_pyvenv', 'pipenv_entry'}
TOOL_ROLES = {'base_python', 'service_python', 'pipenv', 'go', 'git', 'product_git', 's3_python', 'pipenv_interpreter'}
PRODUCT_GIT_PATH = '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin'
FORBIDDEN_PREFIX = ('PYTHON', 'PIPENV_', 'PIP_', 'GIT_', 'GO', 'DYLD_', 'LD_', 'VIRTUAL_ENV',
                    'CONDA', 'UV_', 'PYTEST_', 'BASH_ENV', 'ENV', 'MCP_', 'XDG_CONFIG_HOME',
                    'XDG_CACHE_HOME', 'PYENV', 'ASDF', 'MISE', '__PYVENV_LAUNCHER__',
                    'WORKON_HOME', 'SSH_AUTH_SOCK', 'SSH_AGENT_PID', 'HTTP_PROXY', 'HTTPS_PROXY',
                    'ALL_PROXY', 'NO_PROXY', 'ACTIONS_ID_TOKEN_', 'SETUPTOOLS_USE_DISTUTILS')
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


def mixed_directory_identities(root):
    return {name:c.dir_identity(root/name) for name in ('','.git','py-direct','py-direct/src')}


# Rev1.8 input schema. No old-profile fallback or internal loader simulation.
TRUSTED_TOOLCHAIN_KIND = c.CHILD_ROLE_PROFILE
TRUSTED_TOOLCHAIN_SCOPE = 'ordinary-startup-and-dependencies-of-bound-installations'


def verify_trusted_profile(inputs):
    c.require(type(inputs) is dict and not {'startup','startup_archives','homebrew_startup'} & set(inputs),
              'stale or mixed startup profile')
    profile = inputs.get('trusted_toolchain')
    c.require(type(profile) is dict and set(profile) == {'design','kind','scope','installations','note'}
              and profile['design'] == c.DESIGN and profile['kind'] == TRUSTED_TOOLCHAIN_KIND
              and profile['scope'] == TRUSTED_TOOLCHAIN_SCOPE,
              'explicit Rev1.8 trusted toolchain profile required')
    def factual(value, minimum=1):
        return type(value) is str and minimum <= len(value.strip()) <= 2000 and not any(ord(ch)<32 for ch in value)
    c.require(factual(profile['note'],20), 'missing operator trust context')
    installations = profile['installations']
    c.require(type(installations) is dict and set(installations) == TOOL_ROLES,
              'missing selected installation provenance')
    for role, record in installations.items():
        c.require(type(record) is dict and set(record) == {'version','provenance'}
                  and factual(record['version']) and factual(record['provenance'],4),
                  'missing selected tool version or provenance')
    return profile


def verify_python_startup(inputs, paths, pins, scope=None):
    """Bind necessary launch/venv roles, not the installed import graph.

    Trusted ordinary installed startup code and dependency roots are opaque
    here. Product/private source and fixture checks are independent.
    No interpreter or selector is executed by this check.
    """
    verify_trusted_profile(inputs)
    scope = InstalledInputScope() if scope is None else scope
    c.require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid(),
              'matching nonroot UID/GID required')
    for role in TOOL_ROLES:
        mode = Path(pins[role]['resolved']).lstat().st_mode
        c.require(stat.S_ISREG(mode) and not mode & (stat.S_ISUID | stat.S_ISGID),
                  'privilege-changing selected executable')
    for role, cfg_role in (('service_python','service_pyvenv'), ('s3_python','s3_pyvenv'),
                           ('pipenv_interpreter','pipenv_pyvenv')):
        path = paths[role]; real = Path(pins[role]['resolved'])
        prefix = path.parent.parent
        cfg_path = prefix/'pyvenv.cfg'
        c.require(paths[cfg_role] == cfg_path and prefix.is_dir(), 'unbound interpreter pyvenv.cfg')
        if role != 'pipenv_interpreter':
            c.require(prefix.resolve(strict=True) == prefix and path.parent.resolve(strict=True) == path.parent,
                      'redirected selected project venv')
        for executable in (path, real):
            c.require(not os.path.lexists(executable.parent/'pyvenv.cfg'),
                      'executable-directory pyvenv.cfg not qualified')
        alternate = real.parent.parent/'pyvenv.cfg'
        c.require(alternate.resolve(strict=False) == cfg_path.resolve(strict=True)
                  or not os.path.lexists(alternate), 'unbound base pyvenv.cfg')
        raw = bytearray()
        c.require(scope.read(Path(pins[cfg_role]['resolved']),65536,lexical=cfg_path,capture=raw)
                  == pins[cfg_role]['sha256'], 'selected venv cfg drift')
        values = {}
        for line in bytes(raw).decode('utf-8').splitlines():
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            key, sep, value = line.partition('=')
            c.require(bool(sep) and bool(key.strip()), 'invalid selected venv cfg')
            key = key.strip().lower()
            if key in ('home','include-system-site-packages'):
                c.require(key not in values, 'ambiguous venv cfg')
                values[key] = value.strip()
        c.require(values.get('include-system-site-packages') in
                  (('true','false') if role == 'pipenv_interpreter' else ('false',)),
                  'venv system site packages not qualified')
        home = Path(values.get('home',''))
        c.require(home.is_absolute() and home.is_dir() and not scope.protected(home)
                  and not scope.protected(home.resolve(strict=True)), 'unqualified venv home')
    c.require(paths['pipenv_entry'].name == '__init__.py'
              and paths['pipenv_entry'].parent.name == 'pipenv', 'wrong Pipenv package entry')


# Preserve the original run_module entrypoint and ordinary selected interpreter.
# Check actual necessary protected setup imports in THIS process before effects.
FIRST_INSTALL_PROGRAM = '''import importlib, importlib.util, runpy, sys
from pathlib import Path
source = Path(sys.argv.pop(1))
sys.path.insert(0, str(source))
def exact_origin(origin, expected):
    return isinstance(origin, str) and Path(origin).resolve(strict=True) == source/expected
def refuse():
    raise SystemExit("protected first-install source shadow")
required = {
    "gateway": "gateway/__init__.py",
    "gateway.private_fs": "gateway/private_fs.py",
    "gateway.lbe_mvp_first_setup": "gateway/lbe_mvp_first_setup.py",
    "tools.mvp_exec_first_install": "tools/mvp_exec_first_install.py",
}
def check_loaded():
    for name, module in tuple(sys.modules.items()):
        if name in required:
            if not exact_origin(getattr(module, "__file__", None), required[name]):
                refuse()
            spec = getattr(module, "__spec__", None)
            if spec is not None and not exact_origin(spec.origin, required[name]):
                refuse()
        elif name.startswith("gateway."):
            origin = getattr(module, "__file__", None)
            if not isinstance(origin, str) or not Path(origin).resolve(strict=True).is_relative_to(source/"gateway"):
                refuse()
check_loaded()
def selected(name):
    spec = importlib.util.find_spec(name)
    if spec is None or not exact_origin(spec.origin, required[name]):
        refuse()
selected("tools.mvp_exec_first_install")
for name in ("gateway", "gateway.private_fs", "gateway.lbe_mvp_first_setup"):
    selected(name)
    importlib.import_module(name)
    check_loaded()
selected("tools.mvp_exec_first_install")
check_loaded()
runpy.run_module("tools.mvp_exec_first_install", run_name="__main__")
'''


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



# V1 + V1.1 prospective bounded acceptance: exact selected SDK identity only.
# Historical sessions do not gain this evidence grade by being read again.
SDK_DESIGN = 'be0f8d669c93d8fbcc1454a1ed05bb9fe7db6029'
SDK_PROFILE = 'RC119_MCP_IDENTITY_V1'
SDK_VERSION = '2.3.0'
SDK_OBJECTS = {
    'mcp.client.session': ('ClientSession', 'ClientSession.initialize',
                           'ClientSession.list_tools', 'ClientSession.call_tool'),
    'mcp.client.streamable_http': ('streamable_http_client',),
    'mcp.server.mcpserver': ('Context', 'MCPServer', 'MCPServer.call_tool',
                             'MCPServer.streamable_http_app'),
    'mcp.server.mcpserver.exceptions': ('ToolError',),
    'mcp.types': ('CallToolResult', 'TextContent', 'ToolAnnotations'),
    'mcp.server.transport_security': ('TransportSecuritySettings',),
    'httpx2': ('AsyncClient',),
}
SDK_ROLES = {module+':'+name for module,names in SDK_OBJECTS.items() for name in names}
SDK_API_MODULES = set(SDK_OBJECTS)|{'mcp'}
SDK_SPLIT_PROFILE = 'RC119_MCP_IDENTITY_V2_SPLIT_TYPES'
SDK_TYPES_ROLES = {'mcp.types:'+name for name in SDK_OBJECTS['mcp.types']}
SDK_SPLIT_MODULES = {'mcp_types','mcp_types._types','httpx2._client'}


def sdk_module_name(name):
    return type(name) is str and len(name)<=240 and re.fullmatch(
        r'(mcp|httpx2|mcp_types)(\.[A-Za-z_][A-Za-z_0-9]*)*',name) is not None


def sdk_owner_ok(role,owner,split):
    if not sdk_module_name(owner):
        return False
    if split and role in SDK_TYPES_ROLES:
        return owner=='mcp_types._types'
    if split and role=='httpx2:AsyncClient':
        return owner=='httpx2'
    return owner.split('.')[0]==role.split(':')[0].split('.')[0]


def sdk_dist_dirs(site,*,types_dist=False):
    """Fresh selected-site discovery matching stdlib infos and legacy eggs.

    Ordinary metadata filenames use PEP 503-style normalization; an
    EGG-INFO child of a .egg site instead uses the site's project name
    and legacy normalization (no collapsing dots or repeated underscores).
    Count all matching candidates, even malformed files/aliases, so the
    existing singleton and canonical METADATA checks fail closed.
    Never import the selected package or search other installed sites.
    """
    target='mcp_types' if types_dist else 'mcp'
    base=site.name.lower()
    base_is_egg=base.endswith('.egg')
    legacy_name=base.rpartition('.')[0].partition('-')[0].replace('-','_')
    infos=[]
    eggs=[]
    for path in site.iterdir():
        name=path.name.lower()
        if name.endswith(('.dist-info','.egg-info')):
            stem=name.rpartition('.')[0].partition('-')[0]
            if re.sub(r'[-_.]+','_',stem)==target:
                infos.append(path)
        elif base_is_egg and name=='egg-info' and legacy_name==target:
            eggs.append(path)
    return infos+eggs


def sdk_split_source_check(sources,split):
    """Only inspect selected, digest-checked bytes, never import candidates."""
    import ast
    mirror=ast.parse(sources['mcp.types'])
    mirrored=any(isinstance(n,ast.ImportFrom) and n.level==0
                 and n.module=='mcp_types' for n in mirror.body)
    c.require(split==mirrored,'selected MCP types layout/profile mismatch')
    if not split:
        return
    c.require(any(isinstance(n,ast.ImportFrom) and n.level==0
                  and n.module=='mcp_types' and any(a.name=='*' for a in n.names)
                  for n in mirror.body),'missing official MCP types mirror')
    exports=ast.parse(sources['mcp_types'])
    definitions=ast.parse(sources['mcp_types._types'])
    for role in SDK_TYPES_ROLES:
        name=role.split(':')[1]
        imported=[a for n in exports.body if isinstance(n,ast.ImportFrom)
                  and n.level==0 and n.module=='mcp_types._types'
                  for a in n.names if a.name==name and a.asname in (None,name)]
        declared=[n for n in definitions.body if isinstance(n,ast.ClassDef) and n.name==name]
        c.require(len(imported)==len(declared)==1,'missing or ambiguous selected MCP type definition/export')
    http_entry=ast.parse(sources['httpx2'])
    c.require(any(isinstance(n,ast.ImportFrom) and n.level==1 and n.module=='_client'
                  and any(a.name=='*' or (a.name=='AsyncClient' and a.asname in (None,'AsyncClient'))
                          for a in n.names) for n in http_entry.body),'missing selected httpx2 client export')
    clients=[n for n in ast.parse(sources['httpx2._client']).body
             if isinstance(n,ast.ClassDef) and n.name=='AsyncClient']
    c.require(len(clients)==1 and sum(isinstance(n,ast.FunctionDef) and n.name=='__init__'
              for n in clients[0].body)==1,'missing selected httpx2 AsyncClient definition')
    sessions=[n for n in ast.parse(sources['mcp.client.session']).body
              if isinstance(n,ast.ClassDef) and n.name=='ClientSession']
    c.require(len(sessions)==1,'missing selected ClientSession definition')
    def overload(n):
        return any((isinstance(d,ast.Name) and d.id=='overload')
                   or (isinstance(d,ast.Attribute) and d.attr=='overload')
                   for d in n.decorator_list)
    implementations=[n for n in sessions[0].body if isinstance(n,ast.AsyncFunctionDef)
                     and n.name=='call_tool' and not overload(n)]
    c.require(len(implementations)==1,'missing or ambiguous ClientSession.call_tool implementation')


def sdk_input_shape(inputs, *, required=False):
    """Strict, separately authorized profile; never infer a new grade from old pins."""
    if 'sdk_identity' not in inputs:
        c.require(not required,'prospective SDK identity input required')
        return None
    value=inputs['sdk_identity']
    c.require(type(value) is dict and value.get('profile') in (SDK_PROFILE,SDK_SPLIT_PROFILE),
              'wrong prospective SDK profile/release')
    split=value['profile']==SDK_SPLIT_PROFILE
    keys={'profile','design','name','version','metadata','modules','objects'}
    if split:
        keys.add('types_metadata')
    c.require(set(value)==keys and value['design']==SDK_DESIGN
              and value['name']=='mcp' and value['version']==SDK_VERSION,
              'wrong prospective SDK profile/release')
    modules=value['modules']; objects=value['objects']
    c.require(type(modules) is dict and type(objects) is dict and set(objects)==SDK_ROLES,
              'incomplete selected SDK role inventory')
    for role,owner in objects.items():
        c.require(sdk_owner_ok(role,owner,split),'unqualified SDK definition module')
    extra=SDK_SPLIT_MODULES if split else set()
    c.require(set(modules)==SDK_API_MODULES|set(objects.values())|extra,'wrong selected SDK module set')
    def valid_pin(pin):
        return (type(pin) is dict and set(pin)=={'path','sha256'}
                and type(pin['path']) is str and Path(pin['path']).is_absolute()
                and str(Path(pin['path']))==pin['path'] and '..' not in Path(pin['path']).parts
                and c.is_digest(pin['sha256']))
    c.require(valid_pin(value['metadata']) and (not split or valid_pin(value['types_metadata']))
              and all(sdk_module_name(n) and valid_pin(v) for n,v in modules.items()),
              'invalid selected SDK source pin')
    for name,role in (('mcp','mcp'),('httpx2','httpx2')):
        pin=inputs['pins'][role]
        c.require(modules[name]=={'path':pin['resolved'],'sha256':pin['sha256']},
                  'SDK entry differs from approved existing selected pin')
    return value


def verify_sdk_authority(bundle, *, required=False):
    expected=sdk_input_shape(bundle['inputs'],required=required)
    session=bundle['session']
    grant=c.session_one_use(session)
    c.require((grant is not None)==(expected is not None),'missing or mixed prospective one-use authorization')
    if expected is None:
        c.require('bounded_acceptance_design' not in bundle['owner']
                  and 'bounded_acceptance_design' not in bundle['qualification']
                  and 'sdk_identity_sha256' not in bundle['owner']
                  and 'sdk_identity_sha256' not in bundle['qualification']
                  and 'approved_run_id' not in bundle['owner']
                  and 'approved_run_id' not in bundle['qualification'],
                  'mixed legacy and prospective SDK authorization')
    else:
        for key in ('owner','qualification'):
            item=bundle[key]
            c.require(item.get('bounded_acceptance_design')==SDK_DESIGN
                      and item.get('sdk_identity_sha256')==c.digest(expected)
                      and item.get('approved_run_id')==grant['run_id'],
                      'exact prospective SDK authorization/qualification missing')
        c.require(bundle['owner'].get('approval_ref')==grant['approval_ref']
                  and c.digest(bundle['owner'])==session['owner_decision_sha256']
                  and c.digest(bundle['qualification'])==session['qualification_sha256']
                  and c.digest(bundle['inputs'])==session['inputs_sha256'],
                  'prospective grant/Owner/input binding mismatch')
    return expected


def collect_sdk_identity(inputs, scope, objects):
    """Data-binding seam for the existing separately authorized preparation.

    The caller supplies definition-module identities from inspected selected
    SDK source, never from importing an unapproved interpreter. This function
    only reads those exact selected files and one selected distribution's
    metadata. It does not create a grant, launch a probe or write a file.
    """
    c.require('sdk_identity' not in inputs and type(objects) is dict and set(objects)==SDK_ROLES,
              'exact selected SDK role mapping required')
    split=any(name=='mcp_types._types' for name in objects.values())
    for role,name in objects.items():
        c.require(sdk_owner_ok(role,name,split),'unqualified selected SDK role module')
    roots={}
    for root in ('mcp','httpx2'):
        entry=Path(inputs['pins'][root]['resolved'])
        c.require(entry.name=='__init__.py' and entry.parent.name==root and
                  entry.is_relative_to(Path(inputs['pins']['service_python']['path']).parent.parent),
                  'SDK binding outside selected service venv')
        roots[root]=entry.parent.parent
    def pin(path,limit):
        c.require(path.resolve(strict=True)==path and not scope.protected(path)
                  and not scope.protected_alias(path,path.lstat()),'unsafe selected SDK binding source')
        return {'path':str(path),'sha256':scope.read(path,limit,lexical=path)}
    matches=sdk_dist_dirs(roots['mcp'])
    c.require(len(matches)==1 and matches[0].name.lower().endswith('.dist-info'),
              'missing or ambiguous selected MCP distribution')
    if split:
        roots['mcp_types']=roots['mcp']
    modules={}
    for name in sorted(SDK_API_MODULES|set(objects.values())|(SDK_SPLIT_MODULES if split else set())):
        stem=roots[name.split('.')[0]].joinpath(*name.split('.'))
        choices=[q for q in (stem.with_suffix('.py'),stem/'__init__.py') if os.path.lexists(q)]
        c.require(len(choices)==1,'missing or ambiguous selected SDK binding module')
        modules[name]=pin(choices[0],16*1024**2)
    candidate={'profile':SDK_SPLIT_PROFILE if split else SDK_PROFILE,
               'design':SDK_DESIGN,'name':'mcp','version':SDK_VERSION,
               'metadata':pin(matches[0]/'METADATA',2*1024**2),
               'modules':modules,'objects':dict(objects)}
    if split:
        types_matches=sdk_dist_dirs(roots['mcp'],types_dist=True)
        c.require(len(types_matches)==1 and types_matches[0].name.lower().endswith('.dist-info'),
                  'missing or ambiguous selected MCP types distribution')
        candidate['types_metadata']=pin(types_matches[0]/'METADATA',2*1024**2)
    return verify_sdk_files(dict(inputs,sdk_identity=candidate),scope,required=True)


def verify_sdk_files(inputs, scope, *, required=False):
    """Trusted OS-only selected installed files, not an import or dependency scan.

    Use the already bound service venv. Check the exact candidate metadata and
    relevant source files before any foreign interpreter startup. Repeated
    checks do not establish an adversarial same-UID or complete loader proof.
    """
    expected=sdk_input_shape(inputs,required=required)
    if expected is None:
        return None
    from email.parser import BytesParser
    sites={}
    for root in ('mcp','httpx2'):
        entry=Path(expected['modules'][root]['path'])
        c.require(entry.name=='__init__.py' and entry.parent.name==root
                  and entry.is_relative_to(Path(inputs['pins']['service_python']['path']).parent.parent),
                  'SDK package outside selected venv')
        sites[root]=entry.parent.parent
    site=sites['mcp']
    split=expected['profile']==SDK_SPLIT_PROFILE
    if split:
        sites['mcp_types']=site
        c.require(sites['httpx2']==site,'split SDK roles outside selected site')
    matches=sdk_dist_dirs(site)
    metadata=Path(expected['metadata']['path'])
    c.require(len(matches)==1 and matches[0]==metadata.parent
              and metadata.name=='METADATA' and metadata.parent.name.lower().endswith('.dist-info')
              and metadata.parent.parent==site,'missing or ambiguous selected MCP distribution')
    def read_pin(pin,limit,capture=None):
        path=Path(pin['path'])
        c.require(path.resolve(strict=True)==path and not scope.protected(path)
                  and not scope.protected_alias(path,path.lstat()),'SDK source overlaps protected input')
        c.require(scope.read(path,limit,lexical=path,capture=capture)==pin['sha256'],
                  'selected SDK source bytes drift')
    raw=bytearray()
    read_pin(expected['metadata'],2*1024**2,raw)
    headers=BytesParser().parsebytes(bytes(raw),headersonly=True)
    c.require(not headers.defects and headers.get_all('Name')==['mcp']
              and headers.get_all('Version')==[SDK_VERSION],'actual selected SDK metadata mismatch')
    if split:
        types_matches=sdk_dist_dirs(site,types_dist=True)
        types_metadata=Path(expected['types_metadata']['path'])
        c.require(len(types_matches)==1 and types_matches[0]==types_metadata.parent
                  and types_metadata.name=='METADATA'
                  and types_metadata.parent.name.lower().endswith('.dist-info'),
                  'missing or ambiguous selected MCP types distribution')
        raw=bytearray()
        read_pin(expected['types_metadata'],2*1024**2,raw)
        headers=BytesParser().parsebytes(bytes(raw),headersonly=True)
        c.require(not headers.defects and headers.get_all('Name')==['mcp-types']
                  and headers.get_all('Version')==[SDK_VERSION],
                  'actual selected MCP types metadata mismatch')
    sources={}
    inspect={'mcp.types'}|({'mcp_types','mcp_types._types','httpx2','httpx2._client',
                           'mcp.client.session'} if split else set())
    for name,pin in expected['modules'].items():
        stem=sites[name.split('.')[0]].joinpath(*name.split('.'))
        candidates=[q for q in (stem.with_suffix('.py'),stem/'__init__.py') if os.path.lexists(q)]
        c.require(len(candidates)==1 and str(candidates[0])==pin['path'],
                  'missing, redirected or ambiguous selected SDK module source')
        raw=bytearray() if name in inspect else None
        read_pin(pin,16*1024**2,raw)
        if raw is not None:
            sources[name]=bytes(raw)
    sdk_split_source_check(sources,split)
    return expected


def sdk_runtime_sample(adapter, *, before_use=False, actual_objects=None):
    """Inside the actual authorized service phase, never import to establish trust."""
    import importlib.metadata
    expected=verify_sdk_files(adapter.inputs,
        InstalledInputScope(adapter.prepared,adapter.package_root,adapter.bundle_path),required=True)
    split=expected['profile']==SDK_SPLIT_PROFILE
    root=Path(expected['metadata']['path']).parent.parent
    def distribution(name,pin_key,module_root):
        candidates=list(importlib.metadata.distributions(name=name))
        c.require(len(candidates)==1,'runtime SDK distribution missing or ambiguous')
        dist=candidates[0]
        c.require(dist.metadata.get_all('Name')==[name]
                  and dist.metadata.get_all('Version')==[SDK_VERSION] and dist.version==SDK_VERSION,
                  'runtime SDK release mismatch')
        files=dist.files
        c.require(files is not None,'selected SDK distribution membership unavailable')
        relevant={Path(expected[pin_key]['path'])}|{Path(pin['path']) for mod,pin in expected['modules'].items()
                         if mod==module_root or mod.startswith(module_root+'.')}
        for path in relevant:
            rel=path.relative_to(root).as_posix()
            rows=[row for row in files if str(row)==rel]
            c.require(len(rows)==1 and Path(dist.locate_file(rows[0])).resolve(strict=True)==path,
                      'actual SDK distribution/source membership mismatch')
    distribution('mcp','metadata','mcp')
    if split:
        distribution('mcp-types','types_metadata','mcp_types')
    loaded={}
    for name,pin in expected['modules'].items():
        if name not in sys.modules:
            continue
        mod=sys.modules[name]
        origin=getattr(mod,'__file__',None)
        spec=getattr(mod,'__spec__',None)
        c.require(type(origin) is str and Path(origin).resolve(strict=True)==Path(pin['path'])
                  and spec is not None and type(spec.origin) is str
                  and Path(spec.origin).resolve(strict=True)==Path(pin['path']),
                  'actual loaded SDK module origin mismatch')
        loaded[name]=dict(pin)
    # A known loaded SDK module outside the selected installation is a
    # contradiction, even when its full dynamic graph was not requested.
    for name,mod in tuple(sys.modules.items()):
        package=name.split('.')[0]
        if package=='mcp' or (split and package=='mcp_types'):
            origin=getattr(mod,'__file__',None)
            if type(origin) is str:
                c.require(Path(origin).resolve(strict=True).is_relative_to(root/package),
                          'known foreign loaded SDK origin')
    observed={}
    if before_use:
        c.require(set(loaded)==set(expected['modules']),'required SDK modules not actually loaded')
        for role,owner in expected['objects'].items():
            module,name=role.split(':',1)
            obj=sys.modules[module]
            for attr in name.split('.'):
                obj=getattr(obj,attr)
            c.require(callable(obj) and getattr(obj,'__module__',None)==owner and owner in loaded,
                      'actual SDK API object definition mismatch')
            if split and role in SDK_TYPES_ROLES:
                c.require(isinstance(obj,type)
                          and getattr(sys.modules['mcp_types'],name,None) is obj
                          and getattr(sys.modules['mcp_types._types'],name,None) is obj,
                          'actual MCP types reexport/definition mismatch')
            if split and role=='httpx2:AsyncClient':
                c.require(isinstance(obj,type)
                          and getattr(sys.modules['httpx2._client'],'AsyncClient',None) is obj,
                          'actual httpx2 AsyncClient export/definition mismatch')
                init_code=getattr(obj.__dict__.get('__init__'),'__code__',None)
                c.require(init_code is not None and Path(init_code.co_filename).is_absolute()
                          and Path(init_code.co_filename).resolve(strict=True)==Path(loaded['httpx2._client']['path']),
                          'actual httpx2 AsyncClient implementation origin mismatch')
            code=getattr(obj,'__code__',None)
            if code is not None and (not Path(code.co_filename).is_absolute()
                    or Path(code.co_filename).resolve(strict=False)!=Path(loaded[owner]['path'])):
                # The official streamable HTTP client may use the ordinary
                # stdlib asynccontextmanager decorator. Recognize only its
                # actual helper code and bound wrapped function, not arbitrary
                # __wrapped__ attributes or an unqualified replacement.
                import contextlib
                wrapped=getattr(obj,'__wrapped__',None)
                helpers=contextlib.asynccontextmanager.__code__.co_consts
                closure=getattr(obj,'__closure__',None) or ()
                c.require(role=='mcp.client.streamable_http:streamable_http_client'
                          and any(code is item for item in helpers)
                          and any(cell.cell_contents is wrapped for cell in closure)
                          and getattr(wrapped,'__module__',None)==owner
                          and getattr(wrapped,'__code__',None) is not None
                          and Path(wrapped.__code__.co_filename).resolve(strict=True)==Path(loaded[owner]['path']),
                          'actual SDK callable code origin mismatch')
            observed[role]=owner
        # Verify actual aliases used in the original client and server, not
        # just unrelated importable objects. No alternative SDK calls here.
        client={'mcp.client.session:ClientSession':sys.modules['mcp.client.session'].ClientSession,
                'mcp.client.streamable_http:streamable_http_client':sys.modules['mcp.client.streamable_http'].streamable_http_client,
                'httpx2:AsyncClient':sys.modules['httpx2'].AsyncClient}
        if actual_objects is not None:
            c.require(set(actual_objects)==set(client) and all(actual_objects[k] is v for k,v in client.items()),
                      'actual SIX client SDK aliases mismatch')
        multi=sys.modules.get('gateway.mcp_multi')
        transport=sys.modules.get('gateway.mcp_transport')
        c.require(multi is not None and transport is not None,'actual server SDK path unavailable')
        for mod,public,names in (
            (multi,'mcp.server.mcpserver',('Context','MCPServer')),
            (multi,'mcp.server.mcpserver.exceptions',('ToolError',)),
            (multi,'mcp.types',('CallToolResult','TextContent','ToolAnnotations')),
            (transport,'mcp.server.mcpserver',('MCPServer',)),
            (transport,'mcp.server.transport_security',('TransportSecuritySettings',))):
            c.require(all(getattr(mod,n) is getattr(sys.modules[public],n) for n in names),
                      'actual product SDK server aliases mismatch')
        c.require(multi.StrictWorkspaceMCP.__mro__[1] is multi.MCPServer,
                  'actual SDK service base mismatch')
    return {'identity_sha256':c.digest(expected),'name':'mcp','version':SDK_VERSION,
            'metadata':expected['metadata'],'loaded':loaded,'objects':observed,
            **({'types_metadata':expected['types_metadata']} if split else {})}


def verify_sdk_sample(inputs,sample,*,used):
    """Read-only evidence oracle; no historical installation access/import."""
    expected=sdk_input_shape(inputs,required=True)
    split=expected['profile']==SDK_SPLIT_PROFILE
    keys={'identity_sha256','name','version','metadata','loaded','objects'}
    if split:
        keys.add('types_metadata')
    c.require(type(sample) is dict and set(sample)==keys
              and (not split or sample['types_metadata']==expected['types_metadata'])
              and sample['identity_sha256']==c.digest(expected) and sample['name']=='mcp'
              and sample['version']==SDK_VERSION and sample['metadata']==expected['metadata']
              and type(sample['loaded']) is dict and set(sample['loaded'])<=set(expected['modules'])
              and all(expected['modules'][k]==v for k,v in sample['loaded'].items())
              and sample['objects']==(expected['objects'] if used else {})
              and (not used or sample['loaded']==expected['modules']),
              'missing or contradictory actual SDK identity observation')


def verify_pins(inputs, prepared, package_root=None, bundle_path=None):
    scope = InstalledInputScope(prepared, package_root, bundle_path)
    verify_trusted_profile(inputs)
    pins=inputs['pins']
    c.require(type(pins) is dict and set(pins)==REQUIRED_ROLES, 'missing or unexpected selected source roles')
    paths={}
    wrapper=bytearray()
    for role, pin in pins.items():
        c.require(type(pin) is dict and set(pin)=={'path','resolved','sha256'} and c.is_digest(pin['sha256']), 'invalid source pin')
        path=Path(pin['path']); resolved=Path(pin['resolved'])
        c.require(path.is_absolute() and resolved.is_absolute()
                  and str(path)==pin['path'] and str(resolved)==pin['resolved']
                  and '..' not in path.parts and path.resolve(strict=True)==resolved
                  and resolved.resolve(strict=True)==resolved, 'selected path drift')
        c.require(not scope.protected(path) and not scope.protected(resolved), 'selected installed role overlaps protected path')
        if role in TOOL_ROLES:
            c.require(os.access(path,os.X_OK), 'selected tool not executable')
        else:
            c.require(path==resolved or role=='pipenv_pyvenv', 'redirected non-tool input')
        observed = (scope.read(resolved,2*1024**2,lexical=path,capture=wrapper)
                    if role=='pipenv' else scope.read(resolved,lexical=path))
        c.require(observed==pin['sha256'], 'selected source bytes drift')
        paths[role]=path
    # Use the same digest-checked wrapper bytes, never a second unbound read.
    first = bytes(wrapper).splitlines(keepends=True)[0] if wrapper else b''
    c.require(first.startswith(b'#!') and len(first)<=4096 and first.endswith(b'\n'),
              'invalid Pipenv shebang')
    interpreter=first[2:].strip().decode('utf-8')
    c.require(interpreter.startswith('/') and not any(x.isspace() for x in interpreter)
              and Path(interpreter).name!='env' and paths['pipenv_interpreter']==Path(interpreter),
              'unbound Pipenv interpreter')
    c.require(paths['s3_python']==prepared/'workspace/py-pipenv/.venv/bin/python', 'S3 moved')
    c.dir_identity(prepared/'workspace/py-pipenv/.venv')
    c.require(paths['s3_pyvenv']==paths['s3_python'].parent.parent/'pyvenv.cfg', 'S3 cfg mismatch')
    c.require(paths['service_pyvenv']==paths['service_python'].parent.parent/'pyvenv.cfg', 'service cfg mismatch')
    for role, python_role in (('service_pytest','service_python'),('s3_pytest','s3_python'),
                              ('httpx2','service_python'),('uvicorn','service_python'),('mcp','service_python')):
        c.require(paths[role].is_relative_to(paths[python_role].parent.parent), 'runtime package outside selected venv')
    verify_python_startup(inputs,paths,pins,scope)
    verify_sdk_files(inputs,scope)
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
    sdk=sdk_input_shape(pre['inputs'])
    c.require((sdk is None and 'sdk_preflight' not in pre and 'one_use' not in pre and 'one_use' not in start)
              or (sdk is not None and pre.get('sdk_preflight')==sdk
                  and 'one_use' in start and pre.get('one_use')==c.one_use_grant(start['one_use'])
                  and start['one_use']['run_id']==start['run_id']),
              'original SDK preflight/one-use binding mismatch')
    return pre


def archived_outputs(path,pre):
    root=path/'prior-generated';c.dir_identity(root)
    expected=pre['prior_outputs'];limits=f.generated_paths(*pre['inputs']['runtime'],o1=c.observation.is_o1(pre['inputs']),historical=True)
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


# Exact product write_storage.py backup format for the fixed synthetic SAFE file.
# These are generated evidence, never executable fixture inputs or a general
# allowlist for arbitrary backup trees.
MIXED_BACKUP_WRITES = (
    ('before', b'INITIAL\n', b'BEFORE\n'),
    ('during', b'BEFORE\n', b'DURING\n'),
    ('after', b'DURING\n', b'AFTER\n'),
)
MIXED_BACKUP_NAME = re.compile(r'\.gateway-backups/([0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\.bak)\Z')


def mixed_backup_inventory(path, binding, count, *, historical=False):
    """Read only the exact product-created backup pairs for completed writes.

    Each stage comes from the fixed client order, not from live file contents.
    Verify original same-run receipts, previous synthetic bytes, metadata,
    private file types/modes, and the complete bounded directory inventory.
    No repair, deletion, arbitrary path following, or relaxed live reader.
    """
    c.require(type(count) is int and 0 <= count <= len(MIXED_BACKUP_WRITES), 'unbound MIXED backup stage')
    root = path/'mixed/workspace'
    c.dir_identity(root)
    directory = root/'.gateway-backups'
    for stage, _, _ in MIXED_BACKUP_WRITES[count:]:
        c.require(not os.path.lexists(path/('mixed-'+stage+'-write.json')), 'unexpected later MIXED write receipt')
    if count == 0:
        c.require(not os.path.lexists(directory), 'unexpected pre-write MIXED backup directory')
        return {}
    writes = [history_record(path, 'mixed-'+stage+'-write.json', binding)
              for stage, _, _ in MIXED_BACKUP_WRITES[:count]]
    # Preserve the original grade and proof shape of older sealed evidence
    # whose writer receipts did not record any backup and had no such directory.
    # This is historical verification only; current admission and original
    # sealing always require the actual backup evidence.
    if historical and all('backup_path' not in row for row in writes):
        c.require(not os.path.lexists(directory), 'unbound historical backup directory')
        return None
    directory_identity = c.dir_identity(directory)
    expected = {'.lock': b''}
    for row, (stage, old, new) in zip(writes, MIXED_BACKUP_WRITES[:count]):
        old_sha = hashlib.sha256(old).hexdigest()
        new_sha = hashlib.sha256(new).hexdigest()
        c.require(row.get('workspace') == 'a' and row.get('path') == 'py-direct/safe.txt'
                  and row.get('operation') == 'write' and row.get('dry_run') is False
                  and row.get('applied') is True and row.get('changed') is True
                  and row.get('old_sha256') == old_sha and row.get('new_sha256') == new_sha
                  and type(row.get('size_bytes')) is int and row['size_bytes'] == len(new),
                  'MIXED backup write receipt mismatch: '+stage)
        rel = row.get('backup_path')
        match = MIXED_BACKUP_NAME.fullmatch(rel) if type(rel) is str else None
        c.require(match is not None, 'unbound MIXED backup path')
        name = match[1]
        meta = name[:-4]+'.json'
        c.require(name not in expected and meta not in expected, 'duplicate MIXED backup path')
        expected[name] = old
        expected[meta] = json.dumps({'path': 'py-direct/safe.txt', 'sha256': old_sha,
                                     'bytes': len(old), 'backup': name}, ensure_ascii=True).encode()
    def check_names():
        seen = set()
        with os.scandir(directory) as entries:
            for entry in entries:
                c.require(entry.name in expected and entry.name not in seen, 'unexpected MIXED backup entry')
                seen.add(entry.name)
        c.require(seen == set(expected), 'incomplete MIXED backup inventory')
    check_names()
    found = {}
    for name, value in expected.items():
        raw, data, identity = f.file_identity(directory/name, len(value))
        c.require(stat.S_IMODE(identity[2]) == 0o600 and raw == value, 'MIXED backup bytes or mode mismatch')
        found[name] = {'bytes': data, 'identity': list(identity[:2])}
    check_names()
    c.require(c.dir_identity(directory) == directory_identity, 'MIXED backup directory identity drift')
    return {'directory': directory_identity, 'files': found}


def mixed_physical_effects(path,terminal,phase,binding,*,historical=False):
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
    phases=history_record(path,'mixed-terminal.json',binding).get('phases')
    c.require(phases in (['before'],['before','during'],['before','during','after']), 'invalid MIXED backup terminal stages')
    backups=mixed_backup_inventory(path,binding,len(phases),historical=historical)
    if backups is not None:
        actual['backup_effects']=backups
    return actual



def sdk_phase_receipts(path,start,phase):
    """Exactly the actual original phase receipts; no new result or fake row."""
    if phase=='SIX':
        allowed=c.SIX_FILES
        names={p.name for p in path.iterdir() if p.name.startswith(('Direct-','REST-','MCP-'))}
        c.require(names<=allowed,'unexpected SIX SDK-bound receipt')
        names|={'client-start.json','client-terminal.json'}
    else:
        c.require(phase=='MIXED','invalid SDK phase')
        allowed=c.MIXED_FILES|{'mixed-native-error.json','mixed-failure-effects.json'}
        names={p.name for p in path.iterdir()}&allowed
        c.require({'mixed-start.json','mixed-terminal.json'}<=names,'missing MIXED SDK-bound receipt')
    result={}
    binding=c.run_binding(start)
    for name in names:
        row=c.read(path/name)
        c.require(type(row) is dict and set(row)=={'binding','raw'} and row['binding']==binding
                  and type(row['raw']) is dict,'SDK-bound original receipt drift')
        result[name]=c.digest(row)
    return result


def sdk_phase_record_name(phase,stage):
    c.require(phase in ('SIX','MIXED') and stage in ('START','PRE_USE','END')
              and (stage!='PRE_USE' or phase=='SIX'),'invalid SDK witness stage')
    return phase.lower()+'-sdk-'+stage.lower().replace('_','-')+'.json'


def sdk_phase_envelope(path,start,phase,stage,previous,sample,pid,observed_ns,observed_epoch):
    binding=c.run_binding(start); tag=phase.lower()
    pre=original_preflight(path,start)
    dispatch=c.read(path/(tag+'-dispatch.json'))
    worker=c.read(path/(tag+'-worker-start.json'))
    entry=c.read(path/(tag+'-entry.json'))
    c.require(entry['binding']==binding and c.digest(entry)==dispatch['entry_sha256']
              and dispatch['binding']==binding and dispatch['phase']==phase
              and worker['binding']==binding and worker['raw']['phase']==phase
              and worker['raw']['pid']==pid and type(pid) is int and pid>0
              and pid!=dispatch['parent_pid'],'SDK actual phase/worker mismatch')
    return {'binding':binding,'raw':{'profile':sdk_input_shape(pre['inputs'],required=True)['profile'],'design':SDK_DESIGN,
            'phase':phase,'stage':stage,'pid':pid,
            'inputs_sha256':start['inputs_sha256'],
            'package_sha256':pre['inputs']['package_sha256'],
            'entry_sha256':dispatch['entry_sha256'],
            'dispatch_sha256':c.digest(dispatch),'worker_sha256':c.digest(worker),
            'previous_sha256':previous,'observed_monotonic_ns':observed_ns,
            'observed_epoch':observed_epoch,'sample':sample,
            'six_sdk_predecessor_sha256':c.digest(verify_sdk_phase_records(path,start,'SIX')) if phase=='MIXED' else None,
            'receipts':sdk_phase_receipts(path,start,phase) if stage=='END' else
                ({'client-start.json':c.digest(c.read(path/'client-start.json'))} if stage=='PRE_USE' else {})}}


def record_sdk_phase(control,phase,stage,previous,sample):
    """Exclusive original phase-process witness; no external execution."""
    control.check_records()
    control.reserve(0)
    path=control.path;start=control.start
    if stage=='START':
        c.require(not os.path.lexists(path/('client-start.json' if phase=='SIX' else 'mixed-start.json')),
                  'SDK phase start must precede client effects')
    elif stage=='PRE_USE':
        c.require(not any(p.name.startswith(('Direct-','REST-','MCP-','six-intent-'))
                          or p.name=='client-terminal.json' for p in path.iterdir()),
                  'SDK pre-use must precede all actual request intents')
        history_record(path,'client-start.json',control.binding())
    value=sdk_phase_envelope(path,start,phase,stage,previous,sample,os.getpid(),
                             time.monotonic_ns(),int(time.time()))
    c.save(path/sdk_phase_record_name(phase,stage),value)
    return c.digest(value)


def verify_sdk_phase_records(path,start,phase):
    """Validate the prospective chain; old histories keep original proof shape."""
    pre=original_preflight(path,start); inputs=pre['inputs']
    expected=sdk_input_shape(inputs)
    stages=('START','PRE_USE','END') if phase=='SIX' else ('START','END')
    c.require(phase in ('SIX','MIXED'),'invalid SDK phase')
    names=[sdk_phase_record_name(phase,stage) for stage in stages]
    actual={p.name for p in path.iterdir() if p.name.startswith(phase.lower()+'-sdk-')}
    if expected is None:
        c.require(not actual,'unexpected prospective SDK proof in old run')
        return {}
    c.require(actual==set(names),'missing or extra prospective SDK phase witness')
    tag=phase.lower()
    dispatch=c.read(path/(tag+'-dispatch.json'))
    worker=c.read(path/(tag+'-worker-start.json'))
    pid=worker['raw']['pid']
    proc=history_record(path,tag+'-process.json',c.run_binding(start))
    c.require(type(proc.get('returncode')) is int and proc['returncode']==0,
              'SDK phase process not successfully returned')
    result={};prev=None;last_ns=None;last_epoch=None
    for stage,name in zip(stages,names):
        value=c.read(path/name)
        raw=value['raw']; ns=raw['observed_monotonic_ns']; epoch=raw['observed_epoch']
        c.require(type(ns) is int and type(epoch) is int
                  and dispatch['phase_begin']<=ns/10**9<=dispatch['until']
                  and start['started_epoch']<=epoch<=start['expires_epoch']
                  and (last_ns is None or ns>last_ns)
                  and (last_epoch is None or epoch>=last_epoch),
                  'SDK witness time/order mismatch')
        verify_sdk_sample(inputs,raw['sample'],used=phase=='SIX' and stage!='START')
        c.require(value==sdk_phase_envelope(path,start,phase,stage,prev,raw['sample'],pid,ns,epoch),
                  'wrong-run or altered SDK phase/receipt binding')
        prev=c.digest(value);result[name]=prev
        last_ns=ns;last_epoch=epoch
    return result


def original_setup_prefix(path,start):
    """Read-only positive SETUP and SIX dispatch chain, no outcome inference."""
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
    def phase_chain(stage,expected):
        tag=stage.lower();factual('before-'+tag+'.json')
        entry=direct(tag+'-entry.json')
        c.require(entry==dict({'binding':binding},**expected),'historical phase entry drift')
        dispatch=direct(tag+'-dispatch.json'); worker=wrapped(tag+'-worker-start.json');proc=wrapped(tag+'-process.json')
        c.require(dispatch.get('entry_sha256')==c.digest(entry) and dispatch.get('phase')==stage
                  and worker.get('phase')==stage and type(worker.get('pid')) is int and worker['pid']>0
                  and type(proc.get('returncode')) is int and proc['returncode']==0,'historical phase execution witness mismatch')
        files.update(verify_sdk_phase_records(path,start,stage))
    phase_chain('SIX',{'setup_sha256':setup_hash})
    return binding,pre,files,wrapped,phase_chain


def original_six_prefix(path,start,phase):
    """Retained known ordinary outcome proof; no weaker zero-prefix fallback."""
    binding,pre,files,wrapped,phase_chain=original_setup_prefix(path,start)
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
    files.update(c.qualified_phase_role_hashes(path,start,'SIX',historical=True))
    six_hashes={name:files[name] for name in six_names}
    return binding,pre,files,six_hashes,wrapped,phase_chain


def collect_run_proof(path,start,terminal,phase,*,historical=False):
    """Verify the necessary original proof chain, not the surviving file count.

    All inputs are immutable actual receipts, not generated replacement logs.
    This is called at original completion and again on later reuse. It does
    not execute product, reconstruct missing evidence, or attest descendants.
    """
    c.require(terminal in ('COMPLETED','FAILED') and phase in ('SIX','MIXED')
              and (terminal!='COMPLETED' or phase=='MIXED'),'not a known phase terminal')
    binding,pre,files,six_hashes,wrapped,phase_chain=original_six_prefix(path,start,phase)
    # Additional evidence only for explicitly authorized V1.1 ordinary runs.
    # Retained old known outcomes keep the identical original proof shape.
    first=history_record(path,'client-start.json',binding)
    if 'stop_recovery_contract' in first:
        c.require(first['stop_recovery_contract']==S0_H_DESIGN,'unknown ordinary SIX intent contract')
        bundle,session_record=stop_session_context(path,start,start['started_epoch'])
        six,mixed=stop_client_oracles(bundle,session_record)
        view=H1ReadOnlyView(path,start)
        six_end=history_record(path,'client-terminal.json',binding)
        c.require(six_end.get('listener_completed') is True,'ordinary SIX listener target completion not witnessed')
        if phase=='MIXED':
            c.require(mixed['six_receipts'](view,six,Path(bundle['inputs']['six_path']))==six_hashes
                      and six_end.get('service_closed') is True and six_end.get('context_exit_ok') is True
                      and not os.path.lexists(path/'six-diagnostic.json'),'ordinary completed SIX intent/close drift')
            files.update(six['verified_prefix'](view,18))
        else:
            from repeatable_dev_workflow import ordinary_six_failure
            c.require(ordinary_six_failure(view,six) and six_end.get('service_closed') is True
                      and six_end.get('context_exit_ok') is True,'ordinary SIX nonzero oracle/close drift')
            count=six_end['observed_success_count']
            files.update(six['verified_prefix'](view,count,failed_next=True))
            diagnostic=validate_diagnostic_record(path,start,'SIX','client-terminal.json',six)
            route,case=six['SIX_ORDER'][count]
            c.require(diagnostic['stage']=='RECEIPT_ROLE_QUALIFICATION'
                      and diagnostic['route']==route and diagnostic['case']==case[0]
                      and diagnostic['last_verified_six_row']==count,
                      'ordinary nonzero diagnostic drift')
            files['six-diagnostic.json']=c.digest(c.read(path/'six-diagnostic.json'))
        files['stop-session.json']=c.digest(c.read(path/'stop-session.json'))
        c.require(not any(os.path.lexists(path/n) for n in ('six-stop.json','mixed-diagnostic.json',
                    'mixed-diagnostic-unresolved.json','six-diagnostic-unresolved.json')),
                  'unexpected ordinary stop/exception evidence')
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
        files.update(c.qualified_phase_role_hashes(path,start,'MIXED',historical=True))
        evidence=c.digest({name:files[name] for name in names})
    else:evidence=c.digest(six_hashes)
    post=wrapped('post-effects.json')
    c.require(post.get('terminal')==terminal and type(post.get('outputs')) is dict
              and type(post.get('operator_note')) is str and 20<=len(post['operator_note'])<=2000,'historical effects missing')
    return {'terminal':terminal,'phase':phase,'files':files,'prior_generated':archived_outputs(path,pre),
            'mixed_physical_effects':mixed_physical_effects(path,terminal,phase,binding,historical=historical),
            'evidence_sha256':evidence,'post_effects_sha256':c.digest(post)}


# Adopted one-case H1 contract. These commitments identify the actual old
# evidence, not permission to change history. T0 constructs a separate inert
# fixture and patches the commitments only inside its test process.
H1_DESIGN = 'b8df550d9109abc85d8c83302d283cc086aeb69f'
H1_DESIGN_SHA = 'ed874e12ee54eb5e83b16d16695bbac9121be7332c9da561f25cd34c4686fce7'
H1_RUN = 'O1-7586968115-01'
H1_KIND = 'STOPPED_PREFIX_EFFECTS_COMPATIBLE_H1'
H1_OLD_HEAD = 'f3540b9a915bb6930ee11abdcba26833fe0fdae0'
H1_OLD_TREE = 'e576119a262904f1a0070310ff51c40cb92069c8'
H1_OLD_PACKAGE = '9e13b4593a00fd90b868524e2dcc083edc01c1fb537649322566fe37ebbb10fa'
H1_OLD_BUNDLE = '1a5280de4873d814f0f74eae44e335bca4dbcdb8d0d35581f1da45100d72e714'
H1_OLD_LEDGER = '755ffade16b818185cdd7c392d6fb3ce505ca7258c66076f056c7dda1a3a788b'
H1_ORIGINAL = {
    'start.json':'5c38991e61c8fe3146eaf2b02f145cc1bd77a1b6161fbdfd49f55986660ef72a',
    'terminal.json':'faa55747188c56fe86d0b62ac75865e2aa76e12398a6593e510770da43c0b661',
    'mixed-terminal.json':'deb0557c1c6695ae734839a0b757ba19710581c355963eaf60bbb0b8db3915b3',
    'mixed-before-write.json':'597946a720b6f6158f161b4fc0d17054be21fca0fd0034bac50d7db6e5012055',
}
H1_PACKAGE_FILES = frozenset({'repeatable_dev_entry.py','repeatable_dev_local.py',
    'repeatable_dev_control.py','repeatable_dev_workflow.py','repeatable_dev_fixtures.py',
    'repeatable_dev_observation.py','clients/observe_dev003_six_rev15.py',
    'clients/observe_dev003_mixed_rev15.py'})


def h1_sample(path,limit,*,private=False):
    raw,data,identity=f.file_identity(path,limit)
    mode=stat.S_IMODE(identity[2])
    c.require(not private or mode==0o600,'H1 private file mode drift')
    return raw,{'bytes':data,'identity':list(identity[:2]),'mode':mode}


def h1_json(path):
    raw,sample=h1_sample(path,2*1024**2,private=True)
    value=json.loads(raw)
    c.require(type(value) is dict and c.canonical_bytes(value)==raw,'noncanonical H1 record')
    return value,sample


def h1_package(root,expected):
    """Verify the retained immutable package without importing its code."""
    c.dir_identity(root);c.dir_identity(root/'clients')
    raw,manifest=h1_sample(root/'PACKAGE.sha256',65536,private=True)
    c.require(manifest['bytes']['sha256']==expected,'H1 package manifest drift')
    rows={}
    for line in raw.decode('ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)',line)
        c.require(m is not None and m[2] in H1_PACKAGE_FILES and m[2] not in rows,'H1 package row')
        rows[m[2]]=m[1]
    c.require(set(rows)==H1_PACKAGE_FILES
              and {p.name for p in root.iterdir()}=={n for n in rows if '/' not in n}|{'clients','PACKAGE.sha256'}
              and {p.name for p in (root/'clients').iterdir()}=={Path(n).name for n in rows if '/' in n},
              'H1 package file set')
    for name,digest in rows.items():
        _,value=h1_sample(root/name,2*1024**2,private=True)
        c.require(value['bytes']['sha256']==digest,'H1 package file drift')
    return rows


def h1_original_bundle(prepared,coordinator,path,start,bundle_path):
    """Historical validity at original start; never a current run grant."""
    c.require(bundle_path.parent==prepared,'H1 original bundle outside resource')
    bundle,sample=h1_json(bundle_path)
    c.require(sample['bytes']['sha256']==H1_OLD_BUNDLE,'H1 original bundle drift')
    inputs=bundle['inputs'];session=bundle['session']
    old_package=Path(inputs['six_path']).parent.parent
    c.require(old_package.parent==prepared and inputs['six_path']==str(old_package/'clients/observe_dev003_six_rev15.py')
              and inputs['package_sha256']==H1_OLD_PACKAGE,'H1 original source selection')
    old_rows=h1_package(old_package,H1_OLD_PACKAGE)
    # Constructor only checks canonical evidence and profile; no live session
    # check or foreign execution. Validate old authority at recorded start.
    LocalAdapter(prepared,coordinator,bundle,H1_OLD_BUNDLE,old_package,H1_OLD_PACKAGE,bundle_path)
    pre=original_preflight(path,start)
    c.require(c.valid_session(session,coordinator,start['started_epoch'])==start['session_sha256']
              and start['expires_epoch']==min(start['started_epoch']+4800,session['expires_epoch'])
              and start['inputs_sha256']==c.digest(inputs)
              and pre['inputs']==inputs and pre['reconciled']=={}
              and pre['prior_outputs']==bundle['legacy']['initial_outputs']
              and pre['legacy_effects_sha256']==inputs['legacy_sha256']
              and pre['live_checks_sha256']==c.digest({'note':history_record(path,'operator-note.json',c.run_binding(start))['note'],
                                                       'reconciled':pre['reconciled']})
              and all(pre[k]==session[k] for k in ('host_sha256','inputs_sha256','qualification_sha256','owner_decision_sha256'))
              and bundle['qualification']['external_head']==H1_OLD_HEAD
              and bundle['qualification']['external_tree']==H1_OLD_TREE,
              'H1 original approval/preflight mismatch')
    return bundle,old_package,old_rows


def h1_original_ledger(coordinator,entry,*,resolved=False):
    domain=c.domain_identity(coordinator)
    rows=c.journal_rows(coordinator,domain)
    kinds=['START','EFFECTS','TERMINAL']
    c.require(len(rows)>=3 and [r['kind'] for r in rows[:3]]==kinds
              and all(r['run_id']==H1_RUN for r in rows[:3])
              and hashlib.sha256(b''.join(c.canonical_bytes(r) for r in rows[:3])).hexdigest()==H1_OLD_LEDGER
              and all(entry.get(r['kind'])==r for r in rows[:3])
              and set(entry)==set(kinds)|({'RECONCILED'} if resolved else set()),
              'H1 original ledger prefix drift')
    if resolved:
        c.require(len(rows)>=4 and rows[3]==entry['RECONCILED'],'H1 resolution ledger order')
    else:
        c.require(len(rows)==3,'H1 not sole unresolved history')
    return domain


class H1ReadOnlyView:
    """The unchanged original SIX oracle needs only these read operations."""
    def __init__(self,path,start):
        self.path=path;self.start=start;self.identity=c.dir_identity(path)
    def binding(self):
        return c.run_binding(self.start)
    def check_records(self):
        c.require(c.dir_identity(self.path)==self.identity and c.read_start(self.path)==self.start,
                  'H1 original run drift')
    def six_hashes(self):
        self.check_records()
        return {name:c.digest({'binding':self.binding(),'raw':history_record(self.path,name,self.binding())})
                for name in c.SIX_FILES}


def h1_setup_witnesses(path,pre,binding):
    inputs=pre['inputs'];pins=inputs['pins'];source=Path(inputs['prepared_root'])/'source'
    root=path/'mixed/workspace'
    expected={
        'g05':([pins['base_python']['path'],'-B','-I','-S','tools/g05_ci_admission.py','--expected-head',c.HEAD],source),
        'git-init':([pins['git']['path'],'init','--quiet','--template='+str(path/'empty-git-template'),str(root)],root),
    }
    for name,rel in (('first-install-private','private'),('first-install-mixed-private','mixed/private')):
        expected[name]=([pins['service_python']['path'],'-B','-I','-c',FIRST_INSTALL_PROGRAM,
                         str(source),'--config-dir',str(path/rel),'--confirm-first-install','--confirm-gateway-stopped'],source)
    for label,(argv,cwd) in expected.items():
        record=history_record(path,label+'.command.json',binding)
        c.require(record['argv']==argv and record['cwd']==str(cwd),'H1 original setup invocation')
        raw,observed=h1_sample(path/(label+'.stdout'),2*1024**2,private=True)
        c.require(observed['bytes']['sha256']==record['stdout_sha256'],'H1 original setup stdout')
        if label=='g05':
            needed={f'G05_CHECKED_OUT_HEAD={c.HEAD}',f'G05_CHECKED_OUT_TREE={c.TREE}',
                'G05_HEAD_BLOB_AND_EXEC_MODE=PASS count=443','G05_TRACKED_SHA256_MANIFEST=PASS count=442',
                'G05_REPOSITORY_ADMISSION=PASS'}
            c.require(needed<=set(raw.decode('utf-8').splitlines()),'H1 original G05 proof')
        elif label=='git-init':
            c.require(raw==b'','H1 unexpected Git init output')
        else:
            c.require(json.loads(raw)=={'status':'first_install_provisioned','state':'exec-state',
                      'owner_lock':'owner.lock','exec_enabled':False,'native_command_executed':False},
                      'H1 original first-install proof')


def h1_phase_witnesses(path,pre,binding,domain,*,phases=('SIX','MIXED')):
    c.require(phases in (('SIX',),('SIX','MIXED')),'unsupported phase witness scope')
    inputs=pre['inputs'];pins=inputs['pins'];profile=inputs['trusted_toolchain']
    expected={'executable':pins['service_python']['path'],
        'prefix':str(Path(pins['service_python']['path']).parent.parent),
        'python_version':profile['installations']['service_python']['version'],
        'cache_tag':inputs['runtime'][0],'pytest_version':inputs['runtime'][2],
        'entries':{name:pins[role]['resolved'] for name,role in
                   {'pytest':'service_pytest','httpx2':'httpx2','uvicorn':'uvicorn','mcp':'mcp'}.items()}}
    dispatches=[]
    for phase in phases:
        tag=phase.lower();d=c.read(path/(tag+'-dispatch.json'))
        c.require(set(d)=={'binding','phase','parent_pid','lock_fd','domain','begin','until','phase_begin','entry_sha256'}
                  and d['binding']==binding and d['phase']==phase and d['domain']==domain
                  and type(d['parent_pid']) is int and d['parent_pid']>0
                  and type(d['lock_fd']) is int and d['lock_fd']>=3
                  and all(type(d[k]) in (float,int) and math.isfinite(d[k]) for k in ('begin','until','phase_begin'))
                  and 0<=d['begin']<=d['phase_begin']<d['until']<=d['begin']+4800,
                  'H1 original phase dispatch drift')
        worker=history_record(path,tag+'-worker-start.json',binding)
        w=worker['runtime_observation']
        c.require(set(worker)=={'pid','phase','runtime_observation'} and worker['phase']==phase
                  and type(worker['pid']) is int and worker['pid']>0 and worker['pid']!=d['parent_pid']
                  and type(w) is dict and set(w)==set(expected)|{'loaded'}
                  and all(w[k]==v for k,v in expected.items()) and type(w['loaded']) is list
                  and all(type(x) is str for x in w['loaded'])
                  and len(w['loaded'])==len(set(w['loaded'])) and set(w['loaded'])<=set(expected['entries']),
                  'H1 original service runtime witness')
        dispatches.append(d)
    if phases==('SIX','MIXED'):
        a,b=dispatches
        c.require(all(a[k]==b[k] for k in ('parent_pid','lock_fd','domain','begin','until'))
                  and a['phase_begin']<=b['phase_begin'],'H1 original phase chain')


H1_ORIGINAL_CLIENT_SHA256 = {
    'clients/observe_dev003_six_rev15.py': '2dd57cf684eb1e70dee8e4bb62ebf15f3f047a2719851b63b8b844d460e42e81',
    'clients/observe_dev003_mixed_rev15.py': '30cd737ee9c301a20c6c503d6153e649d3f73dd8ad7dbe004efe2ece0e06a808',
}


def h1_client_oracles(old_package, old_rows):
    """Original immutable client predicate namespaces, never current-as-old."""
    names = ('_rev15_six', '_rev15_mixed')
    files = ('clients/observe_dev003_six_rev15.py','clients/observe_dev003_mixed_rev15.py')
    c.require(all(name in old_rows for name in files), 'H1 original client rows missing')
    # Retain the original exact loaded-module path when its bytes match the old
    # verified package. The new package takes the explicitly pinned old path.
    current = [sys.modules.get(name) for name in names]
    c.require(all(module is not None for module in current), 'H1 bound original client oracle unavailable')
    observed = [h1_sample(Path(module.__file__),2*1024**2,private=True)[1]['bytes']['sha256']
                for module in current]
    if all(actual == old_rows[name] for actual,name in zip(observed,files)):
        return tuple(vars(module) for module in current)
    c.require(all(old_rows[name] == H1_ORIGINAL_CLIENT_SHA256[name] for name in files),
              'H1 unsupported historical client version')
    result = []
    for name,rel in zip(names,files):
        raw,sample=h1_sample(old_package/rel,2*1024**2,private=True)
        c.require(sample['bytes']['sha256']==H1_ORIGINAL_CLIENT_SHA256[rel],
                  'H1 historical client bytes drift')
        # Both pinned old modules have only standard-library top-level imports
        # and definitions. Their __main__ and run() paths are not executed.
        namespace={'__name__': '_h1_historical'+name, '__file__': str(old_package/rel)}
        exec(compile(raw,namespace['__file__'],'exec'),namespace)
        result.append(namespace)
    return tuple(result)


def h1_stopped_prefix(path,start,entry,old_package,old_rows,*,resolved=False):
    """Positive original prefix only. Never manufacture a known outcome."""
    c.require(path.name==H1_RUN and c.read_start(path)==start,'H1 exact historical run required')
    domain=h1_original_ledger(path.parent.parent,entry,resolved=resolved)
    for name,expected in H1_ORIGINAL.items():
        _,sample=h1_sample(path/name,2*1024**2,private=True)
        c.require(sample['bytes']['sha256']==expected,'H1 original receipt commitment drift: '+name)
    binding,pre,files,six_hashes,wrapped,phase_chain=original_six_prefix(path,start,'MIXED')
    c.require(c.observation.is_o1(pre['inputs']),'H1 requires old O1 evidence')
    h1_setup_witnesses(path,pre,binding);h1_phase_witnesses(path,pre,binding,domain)
    # Both clients were manifest-bound by entry before local code runs. Match
    # their actual loaded-file bytes to the retained old package as well.
    six,mixed=h1_client_oracles(old_package,old_rows)
    c.require(mixed['six_receipts'](H1ReadOnlyView(path,start),six,old_package/'clients/observe_dev003_six_rev15.py')
              ==six_hashes,'H1 full original SIX oracle mismatch')
    first=wrapped('mixed-start.json');end=wrapped('mixed-terminal.json')
    c.require(first=={'head':c.HEAD,'tree':c.TREE,'grade':'LOCAL_DEV_OBSERVATION',
              'expires_epoch':start['expires_epoch'],'six_receipt_hashes':six_hashes,'routes':['Direct'],
              'scope':'S1+Git status+File write before/during/after'}
              and end=={'terminal':'UNKNOWN','phases':[],'error_class':'ValueError','service_closed':True,
              'overlap_witnessed':False,'native_s1':'NOT_QUALIFIED','historical_unknown_native':'NOT_RUN',
              'descendant_cleanup':'NOT_PROVEN','source_closure':'NOT_EXHAUSTIVELY_ATTESTED','formal_acceptance':'NOT_RUN'},
              'H1 unexpected MIXED prefix terminal')
    phase_chain('MIXED',{'six_hashes':six_hashes})
    terminal=c.read(path/'terminal.json')
    c.require(terminal==dict(binding,terminal='UNKNOWN',phase='MIXED',
              evidence_sha256=c.digest({'mixed-terminal.json':files['mixed-terminal.json']})),
              'H1 original UNKNOWN evidence mismatch')
    owner=wrapped('mixed-owner-before.json');git=wrapped('mixed-before-git.json')
    previous=wrapped('mixed-before-read-before.json');wrapped('mixed-before-write.json')
    c.require(owner.get('unavailable') is False and owner.get('closing') is False
              and type(owner.get('running_direct_children')) is int and owner['running_direct_children']==0
              and type(owner.get('reserved_slots')) is int and owner['reserved_slots']==0
              and git.get('workspace')=='a' and git.get('command')=='status' and git.get('cwd')=='.'
              and git.get('dry_run') is False and git.get('execute_started') is True
              and git.get('repository_checked') is True and git.get('remote_checked') is False
              and type(git.get('exit_code')) is int and git['exit_code']==0
              and git.get('timed_out') is False and git.get('output_truncated') is False
              and git.get('cleanup_status')=='complete'
              and previous.get('workspace')=='a' and previous.get('path')=='py-direct/safe.txt'
              and previous.get('file_sha256')==hashlib.sha256(b'INITIAL\n').hexdigest()
              and previous.get('truncated') is False,'H1 original first operation proof')
    # Exact existing BEFORE predicate: no native marker or generated cache,
    # exactly one receipt-bound backup pair, no historical bypass.
    view=H1ReadOnlyView(path,start)
    LocalAdapter.verify_mixed_inputs(view_with_inputs(pre['inputs']),view,'BEFORE')
    backup=mixed_backup_inventory(path,binding,1)
    archive=archived_outputs(path,pre)
    files.update({'start.json':c.digest(start),'terminal.json':c.digest(terminal)})
    dirs={'empty-git-template','prior-generated','private','mixed'}
    allowed=set(files)|dirs|({'reconciliation.json'} if resolved else set())
    c.require({q.name for q in path.iterdir()}==allowed,'H1 unexpected/missing original run artifact')
    c.dir_identity(path/'empty-git-template')
    c.require(not list((path/'empty-git-template').iterdir()),'H1 unexpected Git template')
    records={}
    for name,digest in files.items():
        _,item=h1_sample(path/name,2*1024**2,private=True)
        c.require(item['bytes']['sha256']==digest,'H1 original record drift')
        records[name]=item
    physical=h1_physical_prefix(path,pre,binding,backup,archive)
    return {'records':records,'physical':physical,'original_terminal':'UNKNOWN',
            'descendant_cleanup':'NOT_PROVEN','source_closure':'NOT_EXHAUSTIVELY_ATTESTED'}


def view_with_inputs(inputs):
    # No live adapter construction, authority or reservation in the historical
    # fixture checker. Only its already reviewed read-only BEFORE predicate.
    class Inputs:
        pass
    value=Inputs();value.inputs=inputs
    return value


def h1_physical_prefix(path,pre,binding,backup,archive,*,initial=False):
    c.require(type(initial) is bool and (not initial or backup=={}),'invalid initial physical prefix')
    root=path/'mixed/workspace';git=root/'.git'
    c.require({q.name for q in (path/'mixed').iterdir()}=={'private','workspace'},'H1 mixed resource drift')
    result={'directories':{},'files':{},'backup':backup,'archive':archive}
    def directory(p,names):
        identity=c.dir_identity(p)
        c.require({q.name for q in p.iterdir()}==set(names),'H1 unexpected physical directory entry')
        result['directories'][str(p.relative_to(path))]=identity
    def file(p,limit=2*1024**2,private=True):
        raw,sample=h1_sample(p,limit,private=private)
        result['files'][str(p.relative_to(path))]=sample
        return raw
    directory(path/'empty-git-template',())
    directory(path/'mixed',('private','workspace'))
    for rel in ('private','mixed/private'):
        p=path/rel
        directory(p,{'mvp-exec-tools.json','exec-state'}|({'git-state'} if rel=='mixed/private' and not initial else set()))
        directory(p/'exec-state',{'owner.lock'})
        c.require(file(p/'exec-state/owner.lock',0)==b'','H1 owner lock content')
        file(p/'mvp-exec-tools.json',65536)
        if rel=='mixed/private' and not initial:
            directory(p/'git-state',())
    # Known empty-template, unborn local repository after status only. No
    # unbound index, refs, objects, hooks, alternates, locks or other files.
    directory(git,('HEAD','config','objects','refs'))
    c.require(file(git/'HEAD',128) in (b'ref: refs/heads/master\n',b'ref: refs/heads/main\n'),
              'H1 unexpected unborn Git HEAD')
    file(git/'config',65536)
    for rel,children in (('objects',('info','pack')),('objects/info',()),('objects/pack',()),
                         ('refs',('heads','tags')),('refs/heads',()),('refs/tags',())):
        directory(git/rel,children)
    directory(root,('.git','py-direct') if initial else ('.git','.gateway-backups','py-direct'))
    fixed={name for name in f.fixed_paths(o1=True) if name.startswith('py-direct/')}
    fixed|={'py-direct/expected-venv.json','py-direct/test_native_overlap.py','py-direct/safe.txt'}
    directory(root/'py-direct',{Path(n).name for n in fixed if Path(n).parent==Path('py-direct')}|{'src'})
    directory(root/'py-direct/src',{Path(n).name for n in fixed if Path(n).parent==Path('py-direct/src')})
    for name in sorted(fixed):
        file(root/name)
    directory(path/'prior-generated',{Path(n).parts[0] for n in pre['prior_outputs']})
    archive_dirs={str(parent) for name in pre['prior_outputs'] for parent in Path(name).parents if str(parent)!='.'}
    for rel in sorted(archive_dirs):
        directory(path/'prior-generated'/rel,
                  {Path(n).name for n in set(pre['prior_outputs'])|archive_dirs if Path(n).parent==Path(rel)})
    for name in sorted(pre['prior_outputs']):
        file(path/'prior-generated'/name,f.generated_paths(*pre['inputs']['runtime'],o1=True,historical=True)[name],private=False)
    return result


def h1_output_sample(prepared,inputs,*,expected_build=None):
    """Actual bounded shared outputs; identity separate from byte-only map."""
    workspace=prepared/'workspace';runtime=tuple(inputs['runtime'])
    outputs=f.inspect_workspace(workspace,inputs['expected_venv_sha256'],runtime,o1=True)
    limits=f.generated_paths(*runtime,o1=True)
    sample={}
    for rel,value in sorted(outputs.items()):
        _,item=h1_sample(workspace/rel,limits[rel])
        c.require(item['bytes']==value,'H1 shared output bytes drift')
        sample[rel]=item
    c.require(f.inspect_workspace(workspace,inputs['expected_venv_sha256'],runtime,o1=True)==outputs,
              'H1 shared output inventory drift')
    if expected_build is not None:
        c.require(type(expected_build) is dict and expected_build.get('path')=='go-project/bin/app'
                  and outputs.get('go-project/bin/app')=={'sha256':expected_build.get('sha256'),'size':expected_build.get('size')},
                  'H1 final original build mismatch')
    return outputs,sample


def h1_archive_sample(path,pre):
    """P3: stable type/mode/dev/inode and bytes, not mutable link/ctime."""
    archive=archived_outputs(path,pre)
    limits=f.generated_paths(*pre['inputs']['runtime'],o1=True,historical=True)
    result={}
    for name,value in archive.items():
        _,item=h1_sample(path/'prior-generated'/name,limits[name])
        c.require(item['bytes']==value['bytes'] and item['identity']==value['identity'],'H1 archived output drift')
        result[name]=item
    return result


H1_GRANT = 'H1_RECONCILIATION_ONLY_V1'
H1_DECISION = 'APPROVED_H1_NON_NATIVE_DISPOSITION'
H1_SCOPE_FIELDS = frozenset({
    'design_blob','design_sha256','run_id','product_head','product_tree',
    'original_start_sha256','original_terminal_sha256','old_ledger_sha256',
    'old_bundle_sha256','old_bundle_path','old_package_sha256',
    'new_package_root','new_package_sha256','inputs_sha256','uid','host_sha256',
    'coordinator','domain','issued_epoch','expires_epoch',
})
H1_QUALIFICATION_FIELDS = frozenset({'kind','scope_sha256','design_blob','inputs_sha256',
    'external_head','external_tree','external_index_sha256','package_sha256','standards','spec'})
H1_OWNER_FIELDS = frozenset({'decision','scope_sha256','qualification_sha256',
    'trusted_toolchain_sha256','risk_accepted','approval_ref'})
H1_RESOLUTION_FIELDS = frozenset({
    'kind','original_start_sha256','original_terminal_sha256','original_preflight_sha256',
    'inputs_sha256','old_bundle_sha256','old_package_sha256','grant_path','grant_sha256',
    'grant','observed_epoch','domain','proof','proof_sha256','outputs','output_sample','operator_note',
})
H1_NOTE_PREFIX = 'H1_CURRENT_FACTS_CONFIRMED: '
H1_PR_URL = 'https://github.com/chinanjjohn2012/mac-file-gateway/pull/119'


def h1_private_child(prepared,value):
    c.require(type(value) is str,'H1 private path field')
    p=Path(value)
    c.require(p.parent==prepared and str(p)==value and p.is_absolute()
              and '..' not in p.parts and p.resolve(strict=True)==p,'H1 private path drift')
    return p


def h1_grant_context(prepared,coordinator,path,start,grant_path,grant_sha,when,*,live_package=None):
    """Disjoint reconciliation-only authority. Historic checks use record time."""
    c.require(coordinator==prepared/'rev15-control' and path==coordinator/'runs'/H1_RUN,
              'H1 resource/run mismatch')
    grant_path=h1_private_child(prepared,str(grant_path))
    grant,receipt=h1_json(grant_path)
    c.require(receipt['bytes']['sha256']==grant_sha and set(grant)=={'kind','scope','inputs','qualification','owner'}
              and grant['kind']==H1_GRANT,'H1 exact purpose-bound authority required')
    scope=grant['scope'];qualification=grant['qualification'];owner=grant['owner']
    c.require(type(scope) is dict and set(scope)==H1_SCOPE_FIELDS
              and type(qualification) is dict and set(qualification)==H1_QUALIFICATION_FIELDS
              and type(owner) is dict and set(owner)==H1_OWNER_FIELDS,'H1 strict authority schema')
    fixed={'design_blob':H1_DESIGN,'design_sha256':H1_DESIGN_SHA,'run_id':H1_RUN,
           'product_head':c.HEAD,'product_tree':c.TREE,'original_start_sha256':H1_ORIGINAL['start.json'],
           'original_terminal_sha256':H1_ORIGINAL['terminal.json'],'old_ledger_sha256':H1_OLD_LEDGER,
           'old_bundle_sha256':H1_OLD_BUNDLE,'old_package_sha256':H1_OLD_PACKAGE,
           'coordinator':str(coordinator),'domain':c.domain_identity(coordinator)}
    c.require(all(scope[k]==v for k,v in fixed.items())
              and type(scope['uid']) is int and scope['uid']==os.getuid()==os.geteuid()!=0
              and os.getgid()==os.getegid() and c.is_digest(scope['host_sha256'])
              and type(when) is int and type(scope['issued_epoch']) is int and type(scope['expires_epoch']) is int
              and start['started_epoch']<=scope['issued_epoch']<=when and when+300<=scope['expires_epoch'],
              'H1 scope, host/domain or time mismatch')
    old_path=h1_private_child(prepared,scope['old_bundle_path'])
    old,old_package,old_rows=h1_original_bundle(prepared,coordinator,path,start,old_path)
    package=h1_private_child(prepared,scope['new_package_root'])
    package_sha=scope['new_package_sha256']
    c.require(package!=old_package and c.is_digest(package_sha) and package_sha!=H1_OLD_PACKAGE
              and len({grant_path,old_path,old_package,package})==4,'H1 distinct immutable control package required')
    if live_package is not None:
        c.require(live_package==(package,package_sha),'H1 executing package mismatch')
    new_rows=h1_package(package,package_sha)
    for name in H1_PACKAGE_FILES:
        if name.startswith('clients/'):
            c.require(new_rows[name]==old_rows[name],'H1 original client drift')
    inputs=grant['inputs']
    expected=dict(old['inputs'],package_sha256=package_sha,six_path=str(package/'clients/observe_dev003_six_rev15.py'))
    c.require(inputs==expected and scope['inputs_sha256']==c.digest(inputs)
              and scope['uid']==old['session']['uid'] and scope['host_sha256']==old['session']['host_sha256']
              and scope['domain']==old['session']['coordinator_identity'],'H1 old/new input transition mismatch')
    scope_sha=c.digest(scope);profile=verify_trusted_profile(inputs)
    def ref(value,kind):
        return type(value) is str and re.fullmatch(re.escape(H1_PR_URL)+r'#'+kind+r'-[1-9][0-9]*',value) is not None
    c.require(qualification['kind']=='H1_EXACT_CODE_AND_INPUT_QUALIFICATION'
              and qualification['scope_sha256']==scope_sha and qualification['design_blob']==H1_DESIGN
              and qualification['inputs_sha256']==scope['inputs_sha256']
              and qualification['package_sha256']==package_sha
              and all(type(qualification[k]) is str and re.fullmatch(r'[0-9a-f]{40}',qualification[k])
                      for k in ('external_head','external_tree'))
              and c.is_digest(qualification['external_index_sha256'])
              and ref(qualification['standards'],'pullrequestreview') and ref(qualification['spec'],'pullrequestreview')
              and qualification['standards']!=qualification['spec']
              and owner['decision']==H1_DECISION and owner['risk_accepted'] is True
              and owner['scope_sha256']==scope_sha and owner['qualification_sha256']==c.digest(qualification)
              and owner['trusted_toolchain_sha256']==c.digest(profile)
              and ref(owner['approval_ref'],'issuecomment'),'H1 separate exact Owner/code qualification required')
    return grant,old,old_package,old_rows


def h1_current_inputs(prepared,coordinator,grant,old,package,bundle_path):
    scope=grant['scope'];inputs=grant['inputs']
    c.require(c.digest(host_identity())==scope['host_sha256']
              and c.domain_identity(coordinator)==scope['domain'],'H1 actual host/domain drift')
    check_environment(inputs['path_env'])
    minimum=inputs['minimum_free_bytes']
    c.require(type(minimum) is int and minimum>=1024**3 and shutil.disk_usage(prepared).free>=minimum,
              'H1 disk gate')
    c.require(legacy_inventory(prepared)==old['legacy']['inventory']
              and verify_source(prepared/'source')==inputs['source_manifest_sha256'],'H1 retained source/legacy drift')
    paths=verify_pins(inputs,prepared,package,bundle_path)
    c.require(hash_file(prepared/'private/mvp-exec-tools.json')==inputs['tools_sha256']
              and hash_file(prepared/'workspace/py-direct/expected-venv.json')==inputs['expected_venv_sha256'],
              'H1 config drift')
    c.require(Path(sys.executable)==paths['base_python']
              and sys.version.split()[0]==inputs['trusted_toolchain']['installations']['base_python']['version'],
              'H1 exact trusted base interpreter required')


@contextmanager
def h1_owner_locks(path,start,*,include_backup=True):
    """Existing locks only, no product constructor or create/truncate."""
    binding=c.run_binding(start);held=[]
    try:
        targets={}
        for rel in ('private','mixed/private'):
            name='first-install-'+rel.replace('/','-')+'-identity.json'
            targets[path/rel/'exec-state/owner.lock']=history_record(path,name,binding)['identity']['lock']
        backup=path/'mixed/workspace/.gateway-backups/.lock'
        if include_backup:
            targets[backup]=c.file_identity(backup)
        else:
            c.require(not os.path.lexists(backup.parent),'unexpected initial backup directory')
        for p,identity in targets.items():
            fd=c.open_private(p,os.O_RDWR)
            held.append((p,fd,identity))
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            s=os.fstat(fd)
            c.require([s.st_dev,s.st_ino]==identity==c.file_identity(p),'H1 existing owner lock identity drift')
        def check():
            for p,fd,identity in held:
                s=os.fstat(fd)
                c.require([s.st_dev,s.st_ino]==identity==c.file_identity(p),'H1 held lock drift')
        yield check
    finally:
        for _,fd,_ in reversed(held):
            os.close(fd)


def h1_factual_note(value):
    c.require(type(value) is str and value.startswith(H1_NOTE_PREFIX)
              and 20<=len(value[len(H1_NOTE_PREFIX):].strip()) and len(value)<=2000
              and not any(ord(x)<32 for x in value),'H1 explicit current factual confirmation required')
    return value


def h1_resolution_shape(path,start,entry,raw):
    end=c.read(path/'terminal.json')
    c.require(path.name==H1_RUN and set(entry)=={'START','EFFECTS','TERMINAL','RECONCILED'}
              and end['terminal']=='UNKNOWN' and end['phase']=='MIXED'
              and set(raw)==H1_RESOLUTION_FIELDS and raw['kind']==H1_KIND
              and raw['original_start_sha256']==c.digest(start)==H1_ORIGINAL['start.json']
              and raw['original_terminal_sha256']==c.digest(end)==H1_ORIGINAL['terminal.json']
              and raw['original_preflight_sha256']==start['preflight_sha256']
              and raw['inputs_sha256']==start['inputs_sha256']
              and raw['old_bundle_sha256']==H1_OLD_BUNDLE and raw['old_package_sha256']==H1_OLD_PACKAGE
              and raw['domain']==c.domain_identity(path.parent.parent)
              and type(raw['grant_path']) is str and type(raw['grant']) is dict
              and raw['grant_sha256']==c.digest(raw['grant'])
              and type(raw['proof']) is dict and raw['proof_sha256']==c.digest(raw['proof'])
              and type(raw['observed_epoch']) is int
              and type(raw['outputs']) is dict and type(raw['output_sample']) is dict,
              'H1 invalid reconciliation record')
    h1_factual_note(raw['operator_note'])


def validate_output_sample_shape(outputs,sample,inputs):
    limits=f.generated_paths(*inputs['runtime'],o1=True)
    c.require(type(outputs) is dict and type(sample) is dict and set(outputs)==set(sample)<=set(limits),
              'invalid output sample inventory')
    for name,item in sample.items():
        value=outputs[name]
        c.require(type(item) is dict and set(item)=={'bytes','identity','mode'}
                  and type(value) is dict and set(value)=={'sha256','size'} and item['bytes']==value
                  and c.is_digest(value['sha256']) and type(value['size']) is int and 0<=value['size']<=limits[name]
                  and type(item['identity']) is list and len(item['identity'])==2
                  and all(type(x) is int and x>=0 for x in item['identity'])
                  and type(item['mode']) is int and 0<=item['mode']<=0o777 and not item['mode']&0o022,
                  'H1 invalid output identity sample')


def h1_validate_output_sample(outputs,sample,inputs,build):
    validate_output_sample_shape(outputs,sample,inputs)
    c.require(type(build) is dict and build.get('path')=='go-project/bin/app'
              and outputs.get('go-project/bin/app')=={'sha256':build.get('sha256'),'size':build.get('size')},
              'H1 shared output/build evidence mismatch')


def validate_stop_output_sample(outputs,sample,inputs,count,build=None):
    """A qualified prefix permits only case-specific bounded generated paths."""
    validate_output_sample_shape(outputs,sample,inputs)
    c.require(type(count) is int and 0<=count<=18,'invalid stop prefix length')
    for name in outputs:
        if name=='go-project/bin/app':
            c.require(count>=16,'build output before qualified S6')
        elif name.startswith('py-direct/src/__pycache__/'):
            # Only S2 invokes compileall; normal S1 imports run with
            # PYTHONDONTWRITEBYTECODE=1. The globally bounded fixture names
            # alone do not prove permission to carry an uninvoked effect.
            c.require(count>=4,'source bytecode before qualified S2')
        elif name.startswith('py-direct/'):
            c.require(count>=1,'direct output before qualified S1')
        elif name.startswith('py-pipenv/'):
            c.require(count>=7,'pipenv output before qualified S3')
        else:
            c.require(False,'unbound stop generated output')
    if count>=16:
        c.require(type(build) is dict and set(build)=={'path','size','sha256'}
                  and build['path']=='go-project/bin/app'
                  and outputs.get(build['path'])=={'sha256':build['sha256'],'size':build['size']},
                  'last qualified S6 build identity mismatch')
    else:
        c.require(build is None and 'go-project/bin/app' not in outputs,'unexpected pre-S6 build')


def initial_six_setup(path,start):
    """Positive original SETUP/SIX worker and untouched MIXED resources.

    Read-only. This is shared by historical S0-H and prospective stop proofs;
    no verdict or disposition is derived from this alone.
    """
    binding,pre,files,wrapped,_=original_setup_prefix(path,start)
    c.require(c.observation.is_o1(pre['inputs']),'initial stop requires O1')
    h1_setup_witnesses(path,pre,binding)
    h1_phase_witnesses(path,pre,binding,c.domain_identity(path.parent.parent),phases=('SIX',))
    view=H1ReadOnlyView(path,start)
    LocalAdapter.verify_mixed_inputs(view_with_inputs(pre['inputs']),view,'INITIAL')
    backup=mixed_backup_inventory(path,binding,0)
    archive=archived_outputs(path,pre)
    physical=h1_physical_prefix(path,pre,binding,backup,archive,initial=True)
    archive_sample=h1_archive_sample(path,pre)
    return binding,pre,files,physical,archive_sample


def h1_check_resolution(coordinator,path,start,entry,raw):
    h1_resolution_shape(path,start,entry,raw)
    prepared=coordinator.parent
    grant,old,old_package,old_rows=h1_grant_context(prepared,coordinator,path,start,
        Path(raw['grant_path']),raw['grant_sha256'],raw['observed_epoch'])
    c.require(grant==raw['grant'] and grant['scope']['domain']==raw['domain'],'H1 retained authority drift')
    # The original private states are never reused. If a cooperating user
    # holds any of their original locks, current reuse remains blocked.
    with h1_owner_locks(path,start) as locks_current:
        proof=h1_stopped_prefix(path,start,entry,old_package,old_rows,resolved=True)
        locks_current()
    c.require(proof==raw['proof'],'H1 retained original prefix/physical evidence drift')
    build=history_record(path,'MCP-S6.json',c.run_binding(start))['build_output']
    h1_validate_output_sample(raw['outputs'],raw['output_sample'],grant['inputs'],build)
    return grant['inputs'],raw['outputs'],raw['output_sample']


def reconcile_h1(prepared,coordinator,run_id,grant_path,grant_sha,package,package_sha):
    """One exact historical disposition, never a native/run session."""
    c.require(run_id==H1_RUN and sys.stdin.isatty(),'H1 exact personal initiation required')
    c.dir_identity(prepared)
    with c.coordinator_lock(coordinator) as domain:
        entries=c.ledger_inventory(coordinator)
        c.require(list(entries)==[H1_RUN] and set(entries[run_id])=={'START','EFFECTS','TERMINAL'},
                  'H1 not sole unresolved history or already attempted')
        entry=entries[run_id];path=coordinator/'runs'/run_id;start=c.read_start(path)
        with h1_owner_locks(path,start) as locks_current:
            def current():
                locks_current()
                when=int(time.time())
                grant,old,old_package,old_rows=h1_grant_context(prepared,coordinator,path,start,
                    grant_path,grant_sha,when,live_package=(package,package_sha))
                h1_current_inputs(prepared,coordinator,grant,old,package,grant_path)
                c.require(c.ledger_inventory(coordinator)==entries,'H1 original ledger drift')
                proof=h1_stopped_prefix(path,start,entry,old_package,old_rows)
                build=history_record(path,'MCP-S6.json',c.run_binding(start))['build_output']
                outputs,sample=h1_output_sample(prepared,grant['inputs'],expected_build=build)
                h1_validate_output_sample(outputs,sample,grant['inputs'],build)
                locks_current()
                c.require(int(time.time())+300<=grant['scope']['expires_epoch'],'H1 authority expired')
                return grant,proof,outputs,sample
            first=current()
            factual=h1_factual_note(note('Confirm actual bounded prior effects, original child/worker exits, '
                'Gateway and Tunnel stopped, current inputs unchanged, no unresolved effects or interference, '
                'continuing reconciliation-only consent. Enter H1_CURRENT_FACTS_CONFIRMED: followed by actual '
                'factual note (or stop): '))
            c.require(current()==first,'H1 evidence drift after confirmation')
            grant,proof,outputs,sample=first
            when=int(time.time());c.require(when+300<=grant['scope']['expires_epoch'],'H1 authority expired')
            raw={'kind':H1_KIND,'original_start_sha256':c.digest(start),
                 'original_terminal_sha256':H1_ORIGINAL['terminal.json'],
                 'original_preflight_sha256':start['preflight_sha256'],'inputs_sha256':start['inputs_sha256'],
                 'old_bundle_sha256':H1_OLD_BUNDLE,'old_package_sha256':H1_OLD_PACKAGE,
                 'grant_path':str(grant_path),'grant_sha256':grant_sha,'grant':grant,
                 'observed_epoch':when,'domain':domain,'proof':proof,'proof_sha256':c.digest(proof),
                 'outputs':outputs,'output_sample':sample,'operator_note':factual}
            value={'binding':c.run_binding(start),'raw':raw}
            c.require(len(c.canonical_bytes(value))<=2*1024**2,'H1 resolution exceeds record limit')
            locks_current()
            c.require(c.ledger_inventory(coordinator)==entries and int(time.time())+300<=grant['scope']['expires_epoch'],
                      'H1 final ledger/expiry drift')
            # The only permitted writes. Interrupted exclusive save/append is
            # retained as a blocking inconsistency, never repaired/replayed.
            c.save(path/'reconciliation.json',value)
            c.append_journal(coordinator,domain,run_id,'RECONCILED',c.digest(value),c.dir_identity(path))
        history(coordinator,old_initial_outputs(grant,prepared))
    return H1_KIND


# Exact adopted STOP-RECOVERY-V1.1 historical case. No generic UNKNOWN path.
S0_H_RUN='O1-7624476295-01'
S0_H_DESIGN='bb3414131f31ec7063914beba73d59eaffb48d47'
S0_H_OLD_HEAD='245d856f4ea8000d38706e860e41f594d734d0bb'
S0_H_OLD_TREE='52196a59ef10584aa6af65bed3d36013e8ee7180'
S0_H_OLD_INDEX='88e8c23029e95925f2fbbb3d17a57f2a26ffae2947c8d9bf222ee5a503383dfc'
S0_H_OLD_PACKAGE='3fb926b8754ce7b00697c1468e9b55cd41d962241496fc27ea6af7673b5c4147'
S0_H_SUMMARY='d20b11ac6c9b75104d379b9f3b9e36c1252af90a20f5c274f69ae03258ba2903'
S0_H_ARCHIVE_COUNT=11
S0_H_OLD_APPROVAL=H1_PR_URL+'#issuecomment-7624476295'


@contextmanager
def s0_h_locks(coordinator,domain,*,resolved=False):
    """All original locks, no allocation or lock creation; caller owns coordinator."""
    prepared=coordinator.parent
    c.require(coordinator==prepared/'rev15-control' and domain==c.domain_identity(coordinator),'S0-H wrong coordinator')
    entries=c.ledger_inventory(coordinator)
    c.require(list(entries)[:2]==[H1_RUN,S0_H_RUN]
              and (resolved or len(entries)==2)
              and set(entries[H1_RUN])=={'START','EFFECTS','TERMINAL','RECONCILED'}
              and set(entries[S0_H_RUN])=={'START','EFFECTS','TERMINAL'}|({'RECONCILED'} if resolved else set()),
              'S0-H exact chronological history required')
    hpath=coordinator/'runs'/H1_RUN;path=coordinator/'runs'/S0_H_RUN
    hstart=c.read_start(hpath);start=c.read_start(path)
    with h1_owner_locks(hpath,hstart) as hlocks, h1_owner_locks(path,start,include_backup=False) as locks:
        yield entries,hlocks,locks


def s0_h_prefix_locked(coordinator,old_bundle_path,domain,entries,hlocks,locks,*,resolved=False):
    """Positive original prefix under the exact caller-held exclusion."""
    prepared=coordinator.parent;hpath=coordinator/'runs'/H1_RUN;path=coordinator/'runs'/S0_H_RUN
    hstart=c.read_start(hpath);start=c.read_start(path)
    hres=c.resolution_record(hpath,hstart,entries[H1_RUN]);hr=hres['raw']
    h1_resolution_shape(hpath,hstart,entries[H1_RUN],hr)
    hg,_,hp,hrows=h1_grant_context(prepared,coordinator,hpath,hstart,
        Path(hr['grant_path']),hr['grant_sha256'],hr['observed_epoch'])
    c.require(hg==hr['grant'] and hg['scope']['domain']==domain,'S0-H predecessor authority drift')
    hproof=h1_stopped_prefix(hpath,hstart,entries[H1_RUN],hp,hrows,resolved=True)
    c.require(hproof==hr['proof'],'S0-H predecessor original proof drift')
    hbuild=history_record(hpath,'MCP-S6.json',c.run_binding(hstart))['build_output']
    h1_validate_output_sample(hr['outputs'],hr['output_sample'],hg['inputs'],hbuild)
    binding,pre,files,physical,archive_sample=initial_six_setup(path,start)
    previous={H1_RUN:{'terminal_sha256':c.digest(c.read(hpath/'terminal.json')),
        'effects_sha256':c.digest(hr),'reconciliation_sha256':c.digest(hres)}}
    c.require(pre['reconciled']==previous and pre['prior_outputs']==hr['outputs']
              and len(archive_sample)==S0_H_ARCHIVE_COUNT and archive_sample==hr['output_sample'],
              'S0-H exact chronological archive identity required')
    old_bundle_path=h1_private_child(prepared,str(old_bundle_path))
    old,old_sample=h1_json(old_bundle_path);inputs=old['inputs'];session=old['session']
    package=Path(inputs['six_path']).parent.parent
    c.require(package.parent==prepared and inputs['package_sha256']==S0_H_OLD_PACKAGE
              and inputs['six_path']==str(package/'clients/observe_dev003_six_rev15.py')
              and inputs==hg['inputs'],'S0-H original fixed package/input transition')
    rows=h1_package(package,S0_H_OLD_PACKAGE)
    c.require(all(rows[n]==v for n,v in H1_ORIGINAL_CLIENT_SHA256.items()),'S0-H original client source drift')
    LocalAdapter(prepared,coordinator,old,old_sample['bytes']['sha256'],package,S0_H_OLD_PACKAGE,old_bundle_path)
    c.require(old['qualification']['external_head']==S0_H_OLD_HEAD
              and old['qualification']['external_tree']==S0_H_OLD_TREE
              and old['qualification'].get('external_index_sha256')==S0_H_OLD_INDEX
              and old['owner']['approval_ref']==S0_H_OLD_APPROVAL
              and c.valid_session(session,coordinator,start['started_epoch'])==start['session_sha256']
              and start['expires_epoch']==min(start['started_epoch']+4800,session['expires_epoch'])
              and pre['inputs']==inputs and pre['legacy_effects_sha256']==inputs['legacy_sha256']
              and old['legacy']['initial_outputs']==old_initial_outputs(hg,prepared)
              and all(pre[k]==session[k] for k in ('host_sha256','inputs_sha256','qualification_sha256','owner_decision_sha256'))
              and pre['live_checks_sha256']==c.digest({'note':history_record(path,'operator-note.json',binding)['note'],
                                                      'reconciled':previous}),
              'S0-H original normal authority drift')
    original_six,_=h1_client_oracles(package,rows)
    first=history_record(path,'client-start.json',binding)
    expected_first={'head':c.HEAD,'tree':c.TREE,'grade':'LOCAL_DEV_OBSERVATION',
        'expires_epoch':start['expires_epoch'],'case_ids':['S1','S2','S3','S4','S5','S6'],
        'routes':['Direct','REST','MCP'],'expected_s3_input_sha256':{
            'Pipfile':original_six['S3_PIPFILE_SHA256'],'Pipfile.lock':original_six['S3_LOCK_SHA256'],
            'test_fixture.py':original_six['S3_FIXTURE_SHA256']},
        's3':'PLANNED_NOT_RUN','mixed':'NOT_RUN','actual_native_authority':'EXTERNAL_OWNER_DECISION_REQUIRED'}
    end=history_record(path,'client-terminal.json',binding)
    expected_end={'terminal':'UNKNOWN','observed_success_count':0,'expected':18,
        's3_observed_success_count':0,'s3':'NOT_COMPLETE','mixed':'NOT_RUN',
        'error_class':'ExceptionGroup','listener_stopped':True,'descendant_cleanup':'NOT_PROVEN',
        'source_closure':'NOT_EXHAUSTIVELY_ATTESTED','formal_acceptance':'NOT_RUN'}
    c.require(first==expected_first and end==expected_end,'S0-H exact old client witness mismatch')
    hashes={n:c.digest(c.read(path/n)) for n in ('client-start.json','client-terminal.json')}
    terminal=c.read(path/'terminal.json')
    c.require(terminal==dict(binding,terminal='UNKNOWN',phase='SIX',evidence_sha256=c.digest(hashes)),
              'S0-H original UNKNOWN terminal changed')
    files.update(hashes);files.update({'start.json':c.digest(start),'terminal.json':c.digest(terminal)})
    c.require({p.name for p in path.iterdir()}==set(files)|{'empty-git-template','prior-generated','private','mixed'}
              |({'reconciliation.json'} if resolved else set()),'S0-H complete original artifact inventory required')
    samples={}
    for name,expected in files.items():
        _,sample=h1_sample(path/name,2*1024**2,private=True)
        c.require(sample['bytes']['sha256']==expected,'S0-H original record drift')
        samples[name]=sample
    summary={'start':files['start.json'],'effects':files['effect-intent.json'],
        'terminal':files['terminal.json'],'client_terminal':files['client-terminal.json'],
        'six_process':files['six-process.json'],'bundle':old_sample['bytes']['sha256'],
        'h1_resolution':c.digest(hres),'archive_sample':c.digest(archive_sample)}
    c.require(c.digest(summary)==S0_H_SUMMARY,'S0-H original eight-value commitment mismatch')
    # In a later history check the recorded empty output map is validated by
    # the chronological successor archive or current shared sample, not by
    # requiring later legitimate outputs to remain empty forever.
    outputs,sample=({}, {}) if resolved else h1_output_sample(prepared,inputs)
    validate_stop_output_sample(outputs,sample,inputs,0)
    rows=c.journal_rows(coordinator,domain)
    c.require([(r['run_id'],r['kind']) for r in rows[:7]]==
              [(H1_RUN,k) for k in ('START','EFFECTS','TERMINAL','RECONCILED')]+
              [(S0_H_RUN,k) for k in ('START','EFFECTS','TERMINAL')],'S0-H chronological ledger drift')
    resource={'domain':domain,'prepared':c.dir_identity(prepared),
              'source':c.dir_identity(prepared/'source'),'workspace':c.dir_identity(prepared/'workspace'),
              'direct_project':c.dir_identity(prepared/'workspace/py-direct'),
              'run':c.dir_identity(path),'private':physical['directories']['private'],
              'preflight_sha256':start['preflight_sha256'],'inputs_sha256':start['inputs_sha256']}
    hlocks();locks()
    c.require(c.ledger_inventory(coordinator)==entries and c.domain_identity(coordinator)==domain,
              'S0-H original ledger/domain drift')
    return {'kind':'S0_H_READONLY_ORIGINAL_PREFIX_ONLY','summary_sha256':c.digest(summary),
        'original_terminal':'UNKNOWN','records':samples,'physical':physical,
        'archive_sample':archive_sample,'outputs':outputs,'output_sample':sample,
        'old_bundle_sample':old_sample,'old_ledger_sha256':hashlib.sha256(b''.join(c.canonical_bytes(r) for r in rows[:7])).hexdigest(),
        'h1_resolution_sha256':c.digest(hres),'resource':resource}

def s0_h_original_prefix(coordinator,old_bundle_path):
    """Original resource proof only. No original-operation eligibility inferred."""
    with c.coordinator_lock(coordinator) as domain:
        with s0_h_locks(coordinator,domain) as (entries,hlocks,locks):
            proof=s0_h_prefix_locked(coordinator,old_bundle_path,domain,entries,hlocks,locks)
            return dict(proof,original_operation_settlement='NOT_ESTABLISHED',
                        actual_qualification='BLOCKED_ORIGINAL_OPERATION_UNRESOLVED')


class OriginalOperationUnresolved(ValueError):
    """No affirmative original-operation settlement; never a new grant."""


S0_H_OPERATION_SCHEMA='S0_H_ORIGINAL_OPERATION_EVIDENCE_V1'
S0_H_OPERATION_GRADES=('FIRSTHAND_ATTESTATION','RETAINED_RECORD')
S0_H_OPERATION_VARIANTS=('FIRST_ADMISSION_NOT_GRANTED','ORIGINAL_OPERATION_CESSATION_OBSERVED')


def s0_h_fact(value,minimum=20,maximum=1200):
    # Actual factual text is private. Never print it or exception details.
    return type(value) is str and minimum<=len(value.strip())<=maximum and len(value)<=maximum and not any(ord(ch)<32 for ch in value)


def s0_h_operation_binding(coordinator,proof):
    """Bind one possible original request to the original immutable phase."""
    path=coordinator/'runs'/S0_H_RUN
    start=c.read_start(path);pre=original_preflight(path,start)
    dispatch=c.read(path/'six-dispatch.json')
    worker=history_record(path,'six-worker-start.json',c.run_binding(start))
    c.require(proof['resource']['domain']==c.domain_identity(coordinator)
              and proof['records']['start.json']['bytes']['sha256']==c.digest(start)
              and proof['resource']['preflight_sha256']==start['preflight_sha256'],
              'S0-H operation scope drift')
    return {'run_id':S0_H_RUN,'start_sha256':c.digest(start),
            'terminal_sha256':proof['records']['terminal.json']['bytes']['sha256'],
            'old_bundle_sha256':proof['old_bundle_sample']['bytes']['sha256'],
            'inputs_sha256':start['inputs_sha256'],'old_package_sha256':S0_H_OLD_PACKAGE,
            'product_head':c.HEAD,'product_tree':c.TREE,'external_head':S0_H_OLD_HEAD,
            'external_tree':S0_H_OLD_TREE,'external_index_sha256':S0_H_OLD_INDEX,
            'phase':'SIX','phase_dispatch_sha256':c.digest(dispatch),
            'phase_worker_sha256':proof['records']['six-worker-start.json']['bytes']['sha256'],
            'phase_entry_sha256':proof['records']['six-entry.json']['bytes']['sha256'],
            'worker_pid':worker['pid'],'parent_pid':dispatch['parent_pid'],
            'domain':proof['resource']['domain'],'resource_sha256':c.digest(proof['resource']),
            'covered_requests':[{'route':'Direct','case':'S1','request':{
                'workspace':'a','cwd':'py-direct','argv':['python','-m','pytest','-q'],
                'timeout_seconds':120,'dry_run':False}}],
            'expected_child_argv':[pre['inputs']['pins']['service_python']['path'],'-m','pytest','-q'],
            'expected_child_cwd':str(coordinator.parent/'workspace/py-direct'),
            # Original monotonic phase dispatch binds the event window to
            # SIX, not the earlier SETUP. No current PID/time inference.
            'original_event_window':[start['started_epoch']+math.floor(dispatch['phase_begin']-dispatch['begin']),
                min(start['expires_epoch'],start['started_epoch']+math.ceil(min(
                    dispatch['until']-dispatch['begin'],dispatch['phase_begin']-dispatch['begin']+c.CAPS['SIX']))) ]}


def s0_h_validate_operation(coordinator,proof,evidence_path,evidence_sha,when):
    """Strict positive original-operation evidence. An idle resource is not it.

    FIRSTHAND is an explicitly limited personal attestation, not machine proof.
    The fixed old package emits no known original first-gate or child-wait
    record format that establishes the missing positive predicate. No retained
    source format is qualified for this exact historical case. A new normalized
    evidence object (or its copy) cannot become a contemporaneous record.
    RETAINED_RECORD therefore fails closed until actual original source bytes,
    provenance and exact correlation can be independently qualified; never
    silently downgrade it to FIRSTHAND_ATTESTATION.
    """
    c.require(c.is_digest(evidence_sha) and type(when) is int,
              'S0-H original operation evidence missing')
    evidence_path=h1_private_child(coordinator.parent,str(evidence_path))
    value,sample=h1_json(evidence_path)
    expected=s0_h_operation_binding(coordinator,proof)
    c.require(sample['bytes']['sha256']==evidence_sha and set(value)=={
        'schema','binding','variant','provenance','event_interval','collected_epoch','payload','retained_record'}
        and value['schema']==S0_H_OPERATION_SCHEMA and value['binding']==expected
        and value['variant'] in S0_H_OPERATION_VARIANTS and value['provenance'] in S0_H_OPERATION_GRADES,
        'S0-H unbound original-operation evidence')
    interval=value['event_interval'];collected=value['collected_epoch']
    c.require(type(interval) is list and len(interval)==2 and all(type(x) is int for x in interval)
              and type(collected) is int and expected['original_event_window'][0]<=interval[0]<=interval[1]
              <=expected['original_event_window'][1] and interval[1]<=collected<=when,
              'S0-H original observation time mismatch')
    payload=value['payload']
    common={'observer','method','source','facts','limits','scope_confirmed','contradictory_facts'}
    c.require(type(payload) is dict and all(s0_h_fact(payload.get(k),1 if k=='observer' else 20)
              for k in ('observer','source','facts','limits'))
              and payload.get('scope_confirmed') is True and payload.get('contradictory_facts')==[],
              'S0-H actual original observation incomplete or contradictory')
    if value['variant']=='FIRST_ADMISSION_NOT_GRANTED':
        c.require(set(payload)==common|{'stage','action','admitted','earlier_requests','other_admission_channels','sequence'}
                  and payload['admitted'] is False and payload['earlier_requests']==[]
                  and payload['other_admission_channels']=='NONE_CONFIRMED'
                  and s0_h_fact(payload['sequence'])
                  and ((payload['method']=='DIRECT_FIRST_GATE_OBSERVATION'
                        and payload['stage']=='FIRST_ACTION_GATE' and payload['action'] in ('STOP','NON_CONTINUE','EOF'))
                       or (payload['method']=='DIRECT_PRE_REQUEST_STAGE_OBSERVATION'
                           and payload['stage'] in ('SDK_CONTEXT','MCP_INITIALIZE','MCP_LIST_TOOLS','STATUS_COMPARISON')
                           and payload['action']=='PRE_REQUEST_FAILURE')),
                  'S0-H first admission not positively excluded')
    else:
        c.require(set(payload)==common|{'child_pid','worker_pid','route','case','argv','cwd','wait_method','exit_code','admission'}
                  and payload['method']=='DIRECT_ORIGINAL_CHILD_WAIT_OBSERVATION'
                  and payload['wait_method']=='ORIGINAL_DIRECT_CHILD_EXIT_OBSERVED'
                  and payload['admission'] in ('ADMITTED','UNKNOWN')
                  and payload['route']=='Direct' and payload['case']=='S1'
                  and payload['worker_pid']==expected['worker_pid']
                  and type(payload['child_pid']) is int and payload['child_pid']>0
                  and payload['child_pid'] not in (expected['worker_pid'],expected['parent_pid'])
                  and payload['argv']==expected['expected_child_argv'] and payload['cwd']==expected['expected_child_cwd']
                  and type(payload['exit_code']) is int and payload['exit_code']>=0,
                  'S0-H exact original child cessation not established')
    retained=value['retained_record']
    if value['provenance']=='FIRSTHAND_ATTESTATION':
        c.require(retained is None,'S0-H firsthand/retained provenance mismatch')
    else:
        # Deliberately no parser for an invented original schema. Neither a
        # raw file copied into a new normalized shape nor self-declared
        # metadata/mtime is proof of original provenance. Missing supported
        # actual source means the historical operation remains unresolved.
        raise OriginalOperationUnresolved('S0-H retained original source format not qualified')
    return value,sample


S0_H_DESIGN_SHA='38161c6e4b6ae4b464ea09605aa401b4df0db8d54e778f006059c48c69c46520'
S0_H_GRANT='S0_H_RECONCILIATION_ONLY_V1'
S0_H_DECISION='APPROVED_S0_H_NON_NATIVE_DISPOSITION'
S0_H_KIND='STOPPED_SIX_ZERO_COMPATIBLE_S0_H'
S0_H_NOTE_PREFIX='S0_H_CURRENT_FACTS_CONFIRMED: '


def stop_ref(value,kind):
    return type(value) is str and re.fullmatch(re.escape(H1_PR_URL)+r'#'+kind+r'-[1-9][0-9]*',value) is not None


def stop_external_identity(value):
    return (type(value) is dict and set(value)=={'head','tree','index_sha256'}
            and all(type(value[k]) is str and re.fullmatch(r'[0-9a-f]{40}',value[k]) for k in ('head','tree'))
            and c.is_digest(value['index_sha256']))


def stop_package_sample(package,package_sha):
    rows=h1_package(package,package_sha)
    result={'root':c.dir_identity(package),'clients':c.dir_identity(package/'clients'),'files':{}}
    for name,digest in dict(rows,**{'PACKAGE.sha256':package_sha}).items():
        _,sample=h1_sample(package/name,2*1024**2,private=True)
        c.require(sample['bytes']['sha256']==digest,'stop package source drift')
        result['files'][name]=sample
    return result


def s0_h_candidate_locked(coordinator,domain,entries,hlocks,locks,old_path,old_sha,operation_path,operation_sha,
                          package,package_sha,when,*,resolved=False):
    """Reconstruct the complete exact original proof and separate new inputs."""
    prepared=coordinator.parent
    old_path=h1_private_child(prepared,str(old_path))
    try:
        operation_path=h1_private_child(prepared,str(operation_path))
    except (OSError,ValueError,TypeError):
        raise OriginalOperationUnresolved('S0_H_ACTUAL_QUALIFICATION=BLOCKED_ORIGINAL_OPERATION_UNRESOLVED') from None
    package=h1_private_child(prepared,str(package))
    proof=s0_h_prefix_locked(coordinator,old_path,domain,entries,hlocks,locks,resolved=resolved)
    old,old_sample=h1_json(old_path)
    c.require(old_sample==proof['old_bundle_sample'] and old_sample['bytes']['sha256']==old_sha,
              'S0-H original bundle binding drift')
    old_package=Path(old['inputs']['six_path']).parent.parent
    predecessor=c.read(coordinator/'runs'/H1_RUN/'reconciliation.json')['raw']['grant']['scope']
    c.require(package!=old_package and package!=Path(predecessor['old_bundle_path'])
              and package_sha!=S0_H_OLD_PACKAGE and package_sha!=H1_OLD_PACKAGE
              and len({old_path,operation_path,package,old_package})==4,
              'S0-H separate new immutable package required')
    package_sample=stop_package_sample(package,package_sha)
    inputs=dict(old['inputs'],package_sha256=package_sha,six_path=str(package/'clients/observe_dev003_six_rev15.py'))
    try:
        operation,operation_sample=s0_h_validate_operation(coordinator,proof,operation_path,operation_sha,when)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        raise OriginalOperationUnresolved('S0_H_ACTUAL_QUALIFICATION=BLOCKED_ORIGINAL_OPERATION_UNRESOLVED') from None
    c.require(operation['provenance']=='FIRSTHAND_ATTESTATION' and operation['retained_record'] is None,
              'S0-H unsupported retained original source')
    start=c.read_start(coordinator/'runs'/S0_H_RUN)
    scope={'design_blob':S0_H_DESIGN,'design_sha256':S0_H_DESIGN_SHA,'run_id':S0_H_RUN,
           'product_base':'be9796bf8040014454a5b24bc3f694421758cdce',
           'product_head':c.HEAD,'product_tree':c.TREE,
           'old_external':{'head':S0_H_OLD_HEAD,'tree':S0_H_OLD_TREE,'index_sha256':S0_H_OLD_INDEX},
           'old_package_sha256':S0_H_OLD_PACKAGE,'old_bundle_path':str(old_path),'old_bundle_sha256':old_sha,
           'original_start_sha256':c.digest(start),'original_terminal_sha256':proof['records']['terminal.json']['bytes']['sha256'],
           'original_preflight_sha256':start['preflight_sha256'],'old_inputs_sha256':start['inputs_sha256'],
           'old_ledger_sha256':proof['old_ledger_sha256'],'summary_sha256':proof['summary_sha256'],
           'h1_resolution_sha256':proof['h1_resolution_sha256'],'resource_sha256':c.digest(proof['resource']),
           'new_package_root':str(package),'new_package_sha256':package_sha,'package_sample_sha256':c.digest(package_sample),
           'inputs_sha256':c.digest(inputs),'domain':domain,'coordinator':str(coordinator),
           'uid':old['session']['uid'],'host_sha256':old['session']['host_sha256'],
           'proof_sha256':c.digest(proof),'outputs_sha256':c.digest(proof['outputs']),
           'output_sample_sha256':c.digest(proof['output_sample']),
           'operation_path':str(operation_path),'operation_sha256':operation_sha,
           'operation_sample_sha256':c.digest(operation_sample)}
    c.require(scope['uid']==os.getuid()==os.geteuid()!=0 and os.getgid()==os.getegid()
              and verify_trusted_profile(inputs)==verify_trusted_profile(old['inputs']),
              'S0-H original owner/profile drift')
    if not resolved:
        h1_current_inputs(prepared,coordinator,{'scope':scope,'inputs':inputs},old,package,operation_path)
    hlocks();locks()
    c.require(c.ledger_inventory(coordinator)==entries and c.domain_identity(coordinator)==domain,
              'S0-H candidate ledger/domain drift')
    return {'scope':scope,'inputs':inputs,'proof':proof,'operation':operation,
            'operation_sample':operation_sample,'package_sample':package_sample}


def s0_h_current_facts(value):
    c.require(s0_h_fact(value,20,2000) and value.startswith(S0_H_NOTE_PREFIX)
              and s0_h_fact(value[len(S0_H_NOTE_PREFIX):],20,1800),
              'S0-H explicit current personal facts required')
    return value


def s0_h_qualify(coordinator,old_path,old_sha,operation_path,operation_sha,package,package_sha):
    """Read-only candidate evidence; never issues a grant or modifies history."""
    c.require(sys.stdin.isatty(),'S0-H personal qualification required')
    with c.coordinator_lock(coordinator) as domain:
        with s0_h_locks(coordinator,domain) as (entries,hlocks,locks):
            def sample():
                return s0_h_candidate_locked(coordinator,domain,entries,hlocks,locks,old_path,old_sha,
                    operation_path,operation_sha,package,package_sha,int(time.time()))
            first=sample()
            factual=s0_h_current_facts(note('Record actual current facts about original operation settlement, '
                'worker/listener cessation, Gateway/Tunnel stopped, protected inputs and no unresolved interference. '
                'No supplied conclusions. Start the factual record with S0_H_CURRENT_FACTS_CONFIRMED: (or stop): '))
            c.require(sample()==first,'S0-H qualification drift after current facts')
            # Return only scope commitments to caller; raw evidence remains local.
            return {'status':'S0_H_QUALIFICATION_CANDIDATE_ONLY','scope':first['scope'],
                    'candidate_sha256':c.digest(first['scope']),'facts_sha256':c.digest(factual),
                    'observed_epoch':int(time.time())}


def s0_h_grant_context(coordinator,domain,entries,hlocks,locks,grant_path,grant_sha,when,*,live_package=None,resolved=False):
    prepared=coordinator.parent
    grant_path=h1_private_child(prepared,str(grant_path))
    grant,grant_sample=h1_json(grant_path)
    c.require(grant_sample['bytes']['sha256']==grant_sha and set(grant)=={'kind','scope','inputs','qualification','owner'}
              and grant['kind']==S0_H_GRANT,'S0-H separate exact purpose-bound grant required')
    scope=grant['scope'];q=grant['qualification'];owner=grant['owner']
    c.require(type(scope) is dict and type(q) is dict and type(owner) is dict,'S0-H invalid authority structure')
    package=Path(scope['new_package_root']);package_sha=scope['new_package_sha256']
    c.require(live_package is None or live_package==(package,package_sha),'S0-H executing package drift')
    candidate=s0_h_candidate_locked(coordinator,domain,entries,hlocks,locks,Path(scope['old_bundle_path']),scope['old_bundle_sha256'],
        Path(scope['operation_path']),scope['operation_sha256'],package,package_sha,when,resolved=resolved)
    base=candidate['scope'];operation=candidate['operation']
    c.require(set(scope)==set(base)|{'new_external','qualified_epoch','issued_epoch','expires_epoch'}
              and all(scope[k]==v for k,v in base.items()) and grant['inputs']==candidate['inputs']
              and stop_external_identity(scope['new_external']) and scope['new_external']!=scope['old_external']
              and grant_path not in (package,Path(scope['old_bundle_path']),Path(scope['operation_path']))
              and all(type(scope[k]) is int for k in ('qualified_epoch','issued_epoch','expires_epoch'))
              and operation['collected_epoch']<=scope['qualified_epoch']<=scope['issued_epoch']<=when
              and when+300<=scope['expires_epoch'],'S0-H original/current scope or authority time mismatch')
    scope_sha=c.digest(scope)
    c.require(set(q)=={'kind','scope_sha256','candidate_sha256','candidate_ref','design_blob','inputs_sha256',
                       'package_sha256','external','operation_sha256','standards','spec'}
              and q['kind']=='S0_H_EXACT_CODE_AND_INPUT_QUALIFICATION' and q['scope_sha256']==scope_sha
              and q['candidate_sha256']==c.digest(base) and q['design_blob']==S0_H_DESIGN
              and q['inputs_sha256']==scope['inputs_sha256'] and q['package_sha256']==package_sha
              and q['external']==scope['new_external'] and q['operation_sha256']==scope['operation_sha256']
              and stop_ref(q['candidate_ref'],'issuecomment')
              and all(stop_ref(q[k],'pullrequestreview') for k in ('standards','spec')) and q['standards']!=q['spec']
              and not {q['standards'],q['spec']} & {H1_PR_URL+'#pullrequestreview-6302552241',H1_PR_URL+'#pullrequestreview-6302934274',
                  H1_PR_URL+'#pullrequestreview-6294434657',H1_PR_URL+'#pullrequestreview-6294432884'},
              'S0-H actual exact-code and original-operation qualification required')
    c.require(set(owner)=={'decision','scope_sha256','qualification_sha256','operation_sha256',
                          'trusted_toolchain_sha256','risk_accepted','historical_launch_uncertainty_accepted','approval_ref'}
              and owner['decision']==S0_H_DECISION and owner['scope_sha256']==scope_sha
              and owner['qualification_sha256']==c.digest(q) and owner['operation_sha256']==scope['operation_sha256']
              and owner['trusted_toolchain_sha256']==c.digest(verify_trusted_profile(grant['inputs']))
              and owner['risk_accepted'] is True and owner['historical_launch_uncertainty_accepted'] is True
              and stop_ref(owner['approval_ref'],'issuecomment')
              and owner['approval_ref'] not in (q['candidate_ref'],S0_H_OLD_APPROVAL,H1_PR_URL+'#issuecomment-7628474519'),
              'S0-H separate actual disposition approval required')
    hlocks();locks()
    return grant,grant_sample,candidate


def s0_h_resolution_shape(path,start,entry,raw):
    terminal=c.read(path/'terminal.json')
    c.require(path.name==S0_H_RUN and set(entry)=={'START','EFFECTS','TERMINAL','RECONCILED'}
              and terminal['terminal']=='UNKNOWN' and terminal['phase']=='SIX'
              and set(raw)=={'kind','original_start_sha256','original_terminal_sha256','original_preflight_sha256',
                  'inputs_sha256','grant_path','grant_sha256','grant','grant_sample','observed_epoch',
                  'proof','proof_sha256','operation','operation_sample','outputs','output_sample','operator_note'}
              and raw['kind']==S0_H_KIND and raw['original_start_sha256']==c.digest(start)
              and raw['original_terminal_sha256']==c.digest(terminal)
              and raw['original_preflight_sha256']==start['preflight_sha256'] and raw['inputs_sha256']==start['inputs_sha256']
              and type(raw['grant_path']) is str and type(raw['grant']) is dict
              and raw['grant_sha256']==c.digest(raw['grant'])
              and type(raw['grant_sample']) is dict and raw['grant_sample']['bytes']['sha256']==raw['grant_sha256']
              and type(raw['observed_epoch']) is int and type(raw['proof']) is dict
              and raw['proof_sha256']==c.digest(raw['proof']) and type(raw['operation']) is dict
              and type(raw['operation_sample']) is dict
              and type(raw['outputs']) is dict and raw['outputs']=={} and type(raw['output_sample']) is dict and raw['output_sample']=={},
              'S0-H invalid resolution shape')
    s0_h_current_facts(raw['operator_note'])


def s0_h_check_resolution(coordinator,path,start,entry,raw):
    s0_h_resolution_shape(path,start,entry,raw)
    domain=c.domain_identity(coordinator)
    with s0_h_locks(coordinator,domain,resolved=True) as (entries,hlocks,locks):
        grant,sample,candidate=s0_h_grant_context(coordinator,domain,entries,hlocks,locks,
            Path(raw['grant_path']),raw['grant_sha256'],raw['observed_epoch'],resolved=True)
        c.require(grant==raw['grant'] and sample==raw['grant_sample'] and candidate['proof']==raw['proof']
                  and candidate['operation']==raw['operation'] and candidate['operation_sample']==raw['operation_sample'],
                  'S0-H retained original proof/operation/authority drift')
        hlocks();locks()
    return grant['inputs'],raw['outputs'],raw['output_sample']


def reconcile_s0_h(prepared,coordinator,run_id,grant_path,grant_sha,package,package_sha):
    """Exactly one historical non-native disposition. Original UNKNOWN stays."""
    c.require(run_id==S0_H_RUN and prepared==coordinator.parent and sys.stdin.isatty(),
              'S0-H exact personal initiation required')
    with c.coordinator_lock(coordinator) as domain:
        with s0_h_locks(coordinator,domain) as (entries,hlocks,locks):
            def sample():
                return s0_h_grant_context(coordinator,domain,entries,hlocks,locks,grant_path,grant_sha,
                    int(time.time()),live_package=(package,package_sha))
            first=sample()
            factual=s0_h_current_facts(note('Record actual original-operation settlement evidence and current '
                'absence of unresolved interference, stopped Gateway/Tunnel and continuing disposition-only consent. '
                'Start the actual factual record with S0_H_CURRENT_FACTS_CONFIRMED: (or stop): '))
            c.require(sample()==first,'S0-H evidence drift after personal confirmation')
            grant,grant_sample,candidate=first
            path=coordinator/'runs'/run_id;start=c.read_start(path);when=int(time.time())
            raw={'kind':S0_H_KIND,'original_start_sha256':c.digest(start),
                 'original_terminal_sha256':candidate['scope']['original_terminal_sha256'],
                 'original_preflight_sha256':start['preflight_sha256'],'inputs_sha256':start['inputs_sha256'],
                 'grant_path':str(grant_path),'grant_sha256':grant_sha,'grant':grant,'grant_sample':grant_sample,
                 'observed_epoch':when,'proof':candidate['proof'],'proof_sha256':c.digest(candidate['proof']),
                 'operation':candidate['operation'],'operation_sample':candidate['operation_sample'],
                 'outputs':{},'output_sample':{},'operator_note':factual}
            value={'binding':c.run_binding(start),'raw':raw}
            hlocks();locks()
            c.require(c.ledger_inventory(coordinator)==entries and c.domain_identity(coordinator)==domain
                      and when+300<=grant['scope']['expires_epoch'] and int(time.time())+300<=grant['scope']['expires_epoch']
                      and len(c.canonical_bytes(value))<=2*1024**2,'S0-H final ledger/expiry/record gate')
            # Only these two authorized append operations; no retry on torn
            # evidence. Actual invocation requires a separate exact Owner grant.
            c.save(path/'reconciliation.json',value)
            c.append_journal(coordinator,domain,run_id,'RECONCILED',c.digest(value),c.dir_identity(path))
        hraw=c.read(coordinator/'runs'/H1_RUN/'reconciliation.json')['raw']
        history(coordinator,old_initial_outputs(hraw['grant'],prepared))
    return S0_H_KIND


STOP_KIND='STOPPED_AT_SIX_CHECKPOINT'
STOP_NOTE_PREFIX='STOP_CURRENT_FACTS_CONFIRMED: '


def require_stop_normal_authority(bundle):
    """New normal packages require explicit known-stop permission, never H1/S0-H."""
    c.require(type(bundle) is dict and set(bundle)=={'session','inputs','owner','qualification','legacy'},
              'stop normal session envelope required')
    owner=bundle['owner'];q=bundle['qualification'];session=bundle['session']
    c.require(owner.get('decision')=='APPROVED_LOCAL_DEV_REPEATABLE_SESSION'
              and owner.get('stop_recovery_design')==S0_H_DESIGN and owner.get('record_known_stop') is True
              and q.get('stop_recovery_design')==S0_H_DESIGN and q.get('record_known_stop') is True
              and c.digest(owner)==session['owner_decision_sha256'] and c.digest(q)==session['qualification_sha256']
              and stop_external_identity({'head':q.get('external_head'),'tree':q.get('external_tree'),
                                           'index_sha256':q.get('external_index_sha256')})
              and all(stop_ref(q.get(k),'pullrequestreview') for k in ('standards','spec'))
              and q['standards']!=q['spec']
              and not {q['standards'],q['spec']} & {H1_PR_URL+'#pullrequestreview-6302552241',
                  H1_PR_URL+'#pullrequestreview-6302934274',H1_PR_URL+'#pullrequestreview-6294434657',
                  H1_PR_URL+'#pullrequestreview-6294432884'}
              and stop_ref(owner.get('approval_ref'),'issuecomment')
              and owner['approval_ref'] not in (S0_H_OLD_APPROVAL,H1_PR_URL+'#issuecomment-7628474519'),
              'new exact-code qualification and explicit known-stop Owner consent required')


def stop_bundle_context(coordinator,path,start,bundle_path,bundle_sha,when):
    """Historical authority is checked at the original event, never rearmed."""
    prepared=coordinator.parent;bundle_path=h1_private_child(prepared,str(bundle_path))
    bundle,bundle_sample=h1_json(bundle_path)
    c.require(bundle_sample['bytes']['sha256']==bundle_sha,'stop retained bundle bytes drift')
    require_stop_normal_authority(bundle)
    inputs=bundle['inputs'];session=bundle['session'];package=Path(inputs['six_path']).parent.parent
    package=h1_private_child(prepared,str(package));package_sha=inputs['package_sha256']
    c.require(inputs['six_path']==str(package/'clients/observe_dev003_six_rev15.py')
              and package_sha not in (H1_OLD_PACKAGE,S0_H_OLD_PACKAGE),'stop exact new package required')
    package_sample=stop_package_sample(package,package_sha)
    LocalAdapter(prepared,coordinator,bundle,bundle_sha,package,package_sha,bundle_path)
    pre=original_preflight(path,start)
    c.require(type(when) is int and start['started_epoch']<=when and when+300<=start['expires_epoch']
              and c.valid_session(session,coordinator,start['started_epoch'])==start['session_sha256']
              and c.valid_session(session,coordinator,when)==start['session_sha256']
              and start['expires_epoch']==min(start['started_epoch']+4800,session['expires_epoch'])
              and start.get('one_use')==c.session_one_use(session)
              and pre['inputs']==inputs and pre['legacy_effects_sha256']==inputs['legacy_sha256']
              and all(pre[k]==session[k] for k in ('host_sha256','inputs_sha256','qualification_sha256','owner_decision_sha256'))
              and pre['live_checks_sha256']==c.digest({'note':history_record(path,'operator-note.json',c.run_binding(start))['note'],
                                                       'reconciled':pre['reconciled']}),
              'stop original session/preflight authority mismatch')
    return bundle,{'bundle_path':str(bundle_path),'bundle_sha256':bundle_sha,'bundle_sample':bundle_sample,
                   'package_sample':package_sample}


def stop_session_context(path,start,when):
    raw=history_record(path,'stop-session.json',c.run_binding(start))
    c.require(set(raw)=={'bundle_path','bundle_sha256','bundle_sample','package_sample'},'invalid stop session record')
    bundle,actual=stop_bundle_context(path.parent.parent,path,start,Path(raw['bundle_path']),raw['bundle_sha256'],when)
    c.require(raw==actual,'stop original session/package identity drift')
    return bundle,actual


def stop_client_oracles(bundle,session_record):
    """Use the actual manifest-bound reviewed current stop client version.

    A different future controller version must retain a qualified historical
    oracle before reuse. No arbitrary caller-selected code is executed.
    """
    modules=[]
    old_hashes={
        'clients/observe_dev003_six_rev15.py':'36a0cf58f7eb92c3e1a4276c23415896acf31df96fcab130d84da44c3173a8a2',
        'clients/observe_dev003_mixed_rev15.py':'314191617e0867912f6b2b77f6f9cfb3ca21cd9d6f16300236d494cb0f3aaa8b'}
    old_package_sha='ab40d3b4747ecd0468eae147b583e122c06fead3d93c3dbb26e7b91d31d63cc6'
    for mod,rel in (('_rev15_six','clients/observe_dev003_six_rev15.py'),
                    ('_rev15_mixed','clients/observe_dev003_mixed_rev15.py')):
        module=sys.modules.get(mod)
        c.require(module is not None,'stop manifest-bound client unavailable')
        _,sample=h1_sample(Path(module.__file__),2*1024**2,private=True)
        expected=session_record['package_sample']['files'][rel]['bytes']['sha256']
        if sample['bytes']['sha256']==expected:
            modules.append(vars(module))
            continue
        # Only the exact previously reviewed FIX-003 oracle, from its retained
        # original immutable package. No arbitrary historical code or launch.
        c.require(bundle['inputs']['package_sha256']==old_package_sha
                  and sdk_input_shape(bundle['inputs']) is None and expected==old_hashes[rel],
                  'stop historical client version unavailable')
        old_path=Path(bundle['inputs']['six_path']).parent.parent/rel
        raw,original=h1_sample(old_path,2*1024**2,private=True)
        c.require(original['bytes']['sha256']==expected,'retained FIX-003 oracle drift')
        ns={'__name__':'_sdk_historical'+mod,'__file__':str(old_path)}
        exec(compile(raw,ns['__file__'],'exec'),ns)
        modules.append(ns)
    six,mixed=modules
    c.require(six.get('STOP_RECOVERY_CONTRACT')==S0_H_DESIGN
              and mixed['SIX_SHA256']==session_record['package_sample']['files']['clients/observe_dev003_six_rev15.py']['bytes']['sha256'],
              'stop reviewed client contract binding drift')
    return six,mixed


def validate_diagnostic_record(path,start,phase,terminal_name,oracle):
    binding=c.run_binding(start);name=phase.lower()+'-diagnostic.json'
    raw=history_record(path,name,binding)
    cats=raw.get('categories')
    allowed={'RuntimeError','ValueError','EOFError','TimeoutError','OSError','PermissionError','FileNotFoundError',
             'TypeError','KeyError','AssertionError','KeyboardInterrupt','ExceptionGroup','BaseExceptionGroup','OTHER'}
    c.require(set(raw)=={'schema','phase','stage','code','route','case','last_verified_six_row','categories',
                        'truncated','unavailable','terminal_sha256'}
              and raw['schema']=='STOP_RECOVERY_DIAGNOSTIC_V1' and raw['phase']==phase
              and raw['stage'] in oracle['DIAGNOSTIC_STAGES'][phase] and raw['code']==phase+'_'+raw['stage']+'_ERROR'
              and type(raw['last_verified_six_row']) is int and 0<=raw['last_verified_six_row']<=18
              and type(cats) is list and len(cats)<=16 and all(type(v) is str and v in allowed for v in cats)
              and type(raw['truncated']) is bool and type(raw['unavailable']) is bool
              and (bool(cats) or raw['truncated'] or raw['unavailable'])
              and (raw['route'] is None)==(raw['case'] is None)
              and (raw['route'] is None or (raw['route'] in (oracle['SIX_ROUTES'] if phase=='SIX' else oracle['MIXED_GATES'])
                  and raw['case'] in ([v[0] for v in oracle['CASES']] if phase=='SIX' else ['S1'])))
              and raw['terminal_sha256']==c.digest(c.read(path/terminal_name)),
              'stop bounded diagnostic record drift')
    return raw


def stop_original_proof(path,start,when,*,post=None,extra=()):
    """Complete positive closed SIX checkpoint, never an UNKNOWN promotion."""
    binding,pre,files,physical,archive=initial_six_setup(path,start)
    bundle,session_record=stop_session_context(path,start,when)
    six,mixed=stop_client_oracles(bundle,session_record)
    view=H1ReadOnlyView(path,start)
    first=history_record(path,'client-start.json',binding)
    expected={'head':c.HEAD,'tree':c.TREE,'grade':'LOCAL_DEV_OBSERVATION','expires_epoch':start['expires_epoch'],
              'case_ids':[case[0] for case in six['CASES']],'routes':list(six['SIX_ROUTES']),
              'expected_s3_input_sha256':{'Pipfile':six['S3_PIPFILE_SHA256'],'Pipfile.lock':six['S3_LOCK_SHA256'],
                  'test_fixture.py':six['S3_FIXTURE_SHA256']},'s3':'PLANNED_NOT_RUN','mixed':'NOT_RUN',
              'actual_native_authority':'EXTERNAL_OWNER_DECISION_REQUIRED','stop_recovery_contract':S0_H_DESIGN}
    c.require(first==expected,'stop exact client-start witness drift')
    stop=history_record(path,'six-stop.json',binding);count=stop.get('count')
    c.require(type(count) is int and 0<=count<=18,'stop invalid qualified count')
    prefix=six['verified_prefix'](view,count)
    base={'schema':'SIX_STOP_CANDIDATE_V1','phase':'SIX','count':count,'next_index':count+1,'prefix_sha256':c.digest(prefix)}
    diagnostic=None
    if count==18:
        c.require(stop==dict(base,stage='BEFORE_MIXED',reason='STOP',route=None,case=None),'stop invalid after-SIX gate')
        c.require(mixed['six_receipts'](view,six,Path(bundle['inputs']['six_path']),checkpoint_only=True)==view.six_hashes(),
                  'stop complete SIX oracle drift')
    elif stop.get('reason')=='PRE_REQUEST_FAILURE':
        c.require(count==0 and stop.get('stage') in six['PRE_FIRST_STAGES'],'stop not a pre-first request stage')
        diagnostic=validate_diagnostic_record(path,start,'SIX','client-terminal.json',six)
        c.require(diagnostic['stage']==stop['stage'] and diagnostic['last_verified_six_row']==0
                  and diagnostic['route'] is None and not diagnostic['unavailable']
                  and stop==dict(base,stage=stop['stage'],reason='PRE_REQUEST_FAILURE',route=None,case=None,
                      diagnostic_sha256=c.digest({k:v for k,v in diagnostic.items() if k!='terminal_sha256'})),
                  'stop pre-request diagnostic/positive branch drift')
        files['six-diagnostic.json']=c.digest(c.read(path/'six-diagnostic.json'))
    else:
        route,case=six['SIX_ORDER'][count]
        c.require(stop.get('reason') in ('STOP','NON_CONTINUE','EOF')
                  and stop==dict(base,stage='ADMISSION',reason=stop['reason'],route=route,case=case[0]),
                  'stop invalid literal gate decline')
    end=history_record(path,'client-terminal.json',binding)
    expected_end={'terminal':'COMPLETED' if count==18 else 'STOP_CANDIDATE','observed_success_count':count,
                  'expected':18,'s3_observed_success_count':max(0,min(3,count-6)),
                  's3':'OBSERVED_SUCCESS' if count>=9 else 'NOT_COMPLETE','mixed':'NOT_RUN',
                  'error_class':None,'listener_stopped':True,'listener_completed':True,
                  'service_closed':True,'context_exit_ok':True,
                  'descendant_cleanup':'NOT_PROVEN','source_closure':'NOT_EXHAUSTIVELY_ATTESTED','formal_acceptance':'NOT_RUN'}
    if diagnostic is not None:
        c.require(end.get('error_class') in {'RuntimeError','ValueError','EOFError','TimeoutError','OSError','PermissionError',
                    'FileNotFoundError','TypeError','KeyError','AssertionError','ExceptionGroup','OTHER'},
                  'stop missing pre-request error category')
        expected_end['error_class']=end['error_class']
    c.require(end==expected_end,'stop original context/listener/service close not established')
    files.update(prefix)
    for name in ('start.json','client-start.json','client-terminal.json','six-stop.json','stop-session.json'):
        files[name]=c.digest(c.read(path/name))
    dirs={'empty-git-template','prior-generated','private','mixed'}
    c.require({p.name for p in path.iterdir()}==set(files)|dirs|set(extra),'stop unexpected or missing original artifact')
    samples={}
    for name,digest in files.items():
        _,sample=h1_sample(path/name,2*1024**2,private=True)
        c.require(sample['bytes']['sha256']==digest,'stop original record bytes drift')
        samples[name]=sample
    build=None
    if count>=16:
        route,case=six['SIX_ORDER'][count-1]
        build=history_record(path,f'{route}-{case[0]}.json',binding)['build_output']
    if post is None:
        outputs,sample=h1_output_sample(path.parent.parent.parent,bundle['inputs'])
    else:
        outputs,sample=post['outputs'],post['output_sample']
    validate_stop_output_sample(outputs,sample,bundle['inputs'],count,build)
    shared={'prepared':c.dir_identity(path.parent.parent.parent),
            'workspace':c.dir_identity(path.parent.parent.parent/'workspace'),
            'direct_project':c.dir_identity(path.parent.parent.parent/'workspace/py-direct'),
            'pipenv_project':c.dir_identity(path.parent.parent.parent/'workspace/py-pipenv'),
            'go_project':c.dir_identity(path.parent.parent.parent/'workspace/go-project'),
            'source':c.dir_identity(path.parent.parent.parent/'source')}
    return {'count':count,'records':samples,'physical':physical,'prior_archive_sample':archive,
            'prefix':prefix,'stop':stop,'session_record':session_record,'shared':shared,
            'outputs':outputs,'output_sample':sample,'prior_effects_sha256':start['prior_effects_sha256']}


def stop_current_facts(value):
    c.require(s0_h_fact(value,20,2000) and value.startswith(STOP_NOTE_PREFIX)
              and s0_h_fact(value[len(STOP_NOTE_PREFIX):],20,1800),
              'stop actual current factual confirmation required')
    return value


def stop_proof_value(binding,original,post):
    return {'binding':binding,'raw':{'terminal':STOP_KIND,'phase':'SIX','original':original,
                'evidence_sha256':c.digest(original),'post_effects_sha256':c.digest(post)}}


def verify_stop_seal(path,start,entry,end=None,*,held=None):
    """Historical positive stop; physical identity continuity is checked by history."""
    c.require('EFFECTS' in entry and 'SEALED' in entry,'stop retained original seal missing')
    binding=c.run_binding(start);post=history_record(path,'post-effects.json',binding)
    c.require(set(post)=={'terminal','outputs','output_sample','operator_note','observed_epoch','original_sha256'}
              and post['terminal']==STOP_KIND and type(post['observed_epoch']) is int,
              'stop original post-effects shape')
    stop_current_facts(post['operator_note'])
    def sample(locks):
        locks()
        extra={'post-effects.json','run-proof.json'}
        if 'TERMINAL' in entry:extra.add('terminal.json')
        if 'RECONCILED' in entry:extra.add('reconciliation.json')
        original=stop_original_proof(path,start,post['observed_epoch'],post=post,extra=extra)
        proof=c.read(path/'run-proof.json')
        c.require(post['original_sha256']==c.digest(original)
                  and proof==stop_proof_value(binding,original,post)
                  and entry['SEALED']['record_sha256']==c.digest(proof),'stop retained original proof drift')
        if end is not None:
            c.require(end==dict(binding,terminal=STOP_KIND,phase='SIX',
                     evidence_sha256=c.digest(original),effects_sha256=c.digest(post),proof_sha256=c.digest(proof)),
                     'stop original terminal/proof drift')
        locks()
        return proof,post
    if held is not None:return sample(held)
    with h1_owner_locks(path,start,include_backup=False) as locks:
        return sample(locks)


def stop_live_seal(adapter,control):
    """Two complete samples under existing coordinator and run owner locks."""
    c.require(getattr(adapter,'stop_recovery_authorized',False) and getattr(control,'stop_recovery_v11',False)
              and control.phase=='SIX','stop new normal authority required')
    coordinator=adapter.coordinator;path=control.path;start=control.start
    entries=c.ledger_inventory(coordinator)
    c.require(start['run_id']==next(reversed(entries),None) and set(entries[start['run_id']])=={'START','EFFECTS'},
              'stop live ledger not exact START/EFFECTS')
    def held_coordinator():
        control.check_records()
        st=os.fstat(control.lock_fd)
        c.require([st.st_dev,st.st_ino]==control.domain['lock']==c.file_identity(coordinator/'owner.lock'),
                  'stop coordinator lock identity drift')
        fcntl.flock(control.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    with h1_owner_locks(path,start,include_backup=False) as locks:
        def sample(when):
            held_coordinator();locks();control.reserve()
            adapter.check_immutable()
            require_stop_normal_authority(adapter.bundle)
            pre=original_preflight(path,start)
            previous,outputs,pending=history(coordinator,adapter.bundle['legacy']['initial_outputs'],
                                               unresolved_last=start['run_id'],return_h1=True)
            c.require(previous==pre['reconciled'] and outputs==pre['prior_outputs'] and pending is None
                      and c.ledger_inventory(coordinator)==entries,'stop predecessor history/archive drift')
            value=stop_original_proof(path,start,when)
            sr=value['session_record']
            c.require(sr['bundle_path']==str(adapter.bundle_path) and sr['bundle_sha256']==adapter.bundle_sha
                      and c.digest(adapter.session)==start['session_sha256'],'stop live/original authority drift')
            held_coordinator();locks();control.reserve()
            c.require(c.ledger_inventory(coordinator)==entries,'stop final ledger drift')
            return value
        first=sample(int(time.time()))
        factual=stop_current_facts(note(f"run={start['run_id']} phase=SIX: Record actual current no-interference facts, "
            "original close and compatible current generated effects, current consent and any unknowns. "
            "Begin the factual record with STOP_CURRENT_FACTS_CONFIRMED: (or stop): "))
        when=int(time.time())
        second=sample(when)
        c.require(second==first,'stop full proof/physical sample drift after confirmation')
        post={'terminal':STOP_KIND,'outputs':second['outputs'],'output_sample':second['output_sample'],
              'operator_note':factual,'observed_epoch':when,'original_sha256':c.digest(second)}
        proof=stop_proof_value(control.binding(),second,post)
        held_coordinator();locks();control.reserve()
        c.require(c.ledger_inventory(coordinator)==entries and len(c.canonical_bytes(proof))<=2*1024**2
                  and len(c.canonical_bytes(post))<=2*1024**2,'stop final seal gate')
        control._stop_seal_expected=(c.digest(proof),c.digest(post),c.digest(second))
        c.save(path/'post-effects.json',{'binding':control.binding(),'raw':post})
        control.seal_proof(proof)
        control.finish(STOP_KIND,c.digest(second))
    return STOP_KIND


def old_initial_outputs(grant,prepared):
    old,sample=h1_json(h1_private_child(prepared,grant['scope']['old_bundle_path']))
    c.require(sample['bytes']['sha256']==H1_OLD_BUNDLE,'H1 old initial output authority drift')
    return old['legacy']['initial_outputs']


def h1_checked_history(coordinator,reconciled,*,active=None):
    """Full H1 proof, optionally excluding only the bound live START."""
    if H1_RUN in reconciled:
        raw=c.read(coordinator/'runs'/H1_RUN/'reconciliation.json')['raw']
        initial=old_initial_outputs(raw['grant'],coordinator.parent)
    else:
        entries=c.ledger_inventory(coordinator)
        first=next((coordinator/'runs'/rid for rid,entry in entries.items() if rid in reconciled
                    and 'SEALED' in entry and c.read(coordinator/'runs'/rid/'run-proof.json')['raw'].get('terminal')==STOP_KIND),None)
        c.require(first is not None,'strict stop history has no original session')
        bundle,_=stop_session_context(first,c.read_start(first),c.read_start(first)['started_epoch'])
        initial=bundle['legacy']['initial_outputs']
    rid=None
    if active is not None:
        active.check_records()
        rid=active.start['run_id']
        entries=c.ledger_inventory(coordinator)
        c.require(active.path==coordinator/'runs'/rid and active.phase=='SETUP'
                  and active.domain==c.domain_identity(coordinator)
                  and rid!=H1_RUN and rid==next(reversed(entries),None)
                  and set(entries[rid])=={'START'}
                  and entries[rid]['START']['record_sha256']==active.start_hash
                  and entries[rid]['START']['run_identity']==active.path_id
                  and active.start['prior_effects_sha256']==c.digest(reconciled),
                  'H1 expected exact active START only')
        pre=original_preflight(active.path,active.start)
        c.require(pre['reconciled']==reconciled
                  and no_effect_proof(active.path,active.start,entries[rid])==pre['prior_outputs'],
                  'H1 active pre-effect proof drift')
    actual,outputs,pending=history(coordinator,initial,unresolved_last=rid,return_h1=True)
    c.require(actual==reconciled,'H1 full history reconstruction mismatch')
    if active is not None:
        active.check_records()
        c.require(c.ledger_inventory(coordinator)==entries and outputs==pre['prior_outputs'],
                  'H1 active START/history drift')
    return {'outputs':outputs,'sample':pending}


def verified_seal(path,start,entry,end=None):
    c.require('EFFECTS' in entry and 'SEALED' in entry,'missing retained original run proof')
    proof=c.read(path/'run-proof.json');raw=proof['raw'];binding=c.run_binding(start)
    if raw.get('terminal')==STOP_KIND:
        return verify_stop_seal(path,start,entry,end)
    c.require(proof=={'binding':binding,'raw':collect_run_proof(path,start,raw['terminal'],raw['phase'],historical=True)},'historical sealed proof drift')
    if end is not None:
        c.require(end.get('proof_sha256')==c.digest(proof) and end.get('effects_sha256')==raw['post_effects_sha256']
                  and end.get('evidence_sha256')==raw['evidence_sha256'] and end.get('terminal')==raw['terminal']
                  and end.get('phase')==raw['phase'],'historical terminal/proof digest mismatch')
    return proof,history_record(path,'post-effects.json',binding)


def no_effect_proof(path,start,entry):
    c.require('EFFECTS' not in entry and 'SEALED' not in entry,'prior effects may have started')
    allowed={'start.json','preflight.json','operator-note.json','terminal.json','reconciliation.json'}
    if os.path.lexists(path/'stop-session.json'):
        stop_session_context(path,start,start['started_epoch']);allowed.add('stop-session.json')
    c.require({q.name for q in path.iterdir()}<=allowed,'unexpected pre-effect evidence')
    pre=original_preflight(path,start)
    if os.path.lexists(path/'operator-note.json'):history_record(path,'operator-note.json',c.run_binding(start))
    return pre['prior_outputs']


def history(coordinator, initial_outputs, *, unresolved_last=None, return_h1=False):
    """Chronological ledger plus original proof closure; no surviving-only inference."""
    entries=c.ledger_inventory(coordinator);reconciled={};outputs=initial_outputs
    pending=None;h1_inputs=None
    def current_pending():
        if pending is not None:
            c.require(h1_output_sample(coordinator.parent,h1_inputs)==(outputs,pending),'H1 current shared identity drift')
    for rid,entry in entries.items():
        p=coordinator/'runs'/rid;start=c.read_start(p);pre=original_preflight(p,start)
        c.require(pre['reconciled']==reconciled and pre['prior_outputs']==outputs,'historical ledger gap or fork')
        end=c.read(p/'terminal.json') if 'TERMINAL' in entry else None
        if pending is not None and 'EFFECTS' in entry:
            c.require(h1_archive_sample(p,pre)==pending,'H1 successor archive identity drift')
            pending=None
        if rid==unresolved_last:
            c.require(rid==next(reversed(entries)) and 'RECONCILED' not in entry
                      and (end is None or end['terminal']=='UNKNOWN'),'not the unresolved last run')
            current_pending()
            return (reconciled,outputs,pending) if return_h1 else (reconciled,outputs)
        if 'RECONCILED' in entry:
            resolution=c.resolution_record(p,start,entry);raw=resolution['raw']
            if raw['kind']==H1_KIND:
                c.require(rid==H1_RUN and not reconciled and pending is None,'H1 history position mismatch')
                h1_inputs,outputs,pending=h1_check_resolution(coordinator,p,start,entry,raw)
                reconciled[rid]={'terminal_sha256':c.digest(end),'effects_sha256':c.digest(raw),
                                 'reconciliation_sha256':c.digest(resolution)}
                continue
            if raw['kind']==S0_H_KIND:
                c.require(rid==S0_H_RUN and set(reconciled)=={H1_RUN} and pending is None,
                          'S0-H history position mismatch')
                h1_inputs,outputs,pending=s0_h_check_resolution(coordinator,p,start,entry,raw)
                reconciled[rid]={'terminal_sha256':c.digest(end),'effects_sha256':c.digest(raw),
                                 'reconciliation_sha256':c.digest(resolution)}
                continue
            c.require(raw.get('original_preflight_sha256')==start['preflight_sha256']
                      and raw.get('inputs_sha256')==start['inputs_sha256']
                      and c.is_digest(raw.get('reconciliation_session_sha256'))
                      and type(raw.get('operator_note')) is str and 20<=len(raw['operator_note'])<=2000,'reconciliation authority/evidence drift')
            if raw['kind']=='PROVEN_PRE_EFFECT_NO_START':
                c.require(raw.get('proof_sha256') is None and raw['outputs']==no_effect_proof(p,start,entry),'pre-effect reconciliation drift')
            else:
                proof,post=verified_seal(p,start,entry)
                c.require(end is None and raw.get('proof_sha256')==c.digest(proof) and raw['outputs']==post['outputs'],'sealed outcome reconciliation drift')
                if post.get('terminal')==STOP_KIND:
                    h1_inputs=pre['inputs'];pending=post['output_sample']
            reconciled[rid]={'terminal_sha256':c.digest(end) if end is not None else None,
                'effects_sha256':c.digest(raw),'reconciliation_sha256':c.digest(resolution)}
            outputs=raw['outputs']
        else:
            if end is None:raise FileNotFoundError('unresolved historical run')
            c.require(end['terminal'] in ('COMPLETED','FAILED',STOP_KIND),'unknown historical run')
            proof,post=verified_seal(p,start,entry,end)
            reconciled[rid]={'terminal_sha256':c.digest(end),'effects_sha256':c.digest(post)}
            outputs=post['outputs']
            if end['terminal']==STOP_KIND:
                h1_inputs=pre['inputs'];pending=post['output_sample']
    c.require(unresolved_last is None,'unresolved run not found')
    current_pending()
    return (reconciled,outputs,pending) if return_h1 else (reconciled,outputs)


def reconcile_sealed_stop_locked(adapter,run_id,domain,entries,before_history,session_sha):
    """Existing sealed-known recovery, with the new stop physical sample.

    No promotion of an actual UNKNOWN terminal; no new seal or terminal.
    Caller holds original coordinator lock throughout.
    """
    coordinator=adapter.coordinator;path=coordinator/'runs'/run_id;start=c.read_start(path);entry=entries[run_id]
    c.require('TERMINAL' not in entry and set(entry)=={'START','EFFECTS','SEALED'},
              'sealed stop recovery requires original missing terminal')
    adapter.enable_stop_recovery()
    initial=adapter.bundle['legacy']['initial_outputs']
    with h1_owner_locks(path,start,include_backup=False) as locks:
        def sample():
            locks();adapter.check_immutable()
            proof,post=verify_stop_seal(path,start,entry,held=locks)
            c.require(h1_output_sample(adapter.prepared,adapter.inputs)==(post['outputs'],post['output_sample'])
                      and history(coordinator,initial,unresolved_last=run_id,return_h1=True)==before_history
                      and c.ledger_inventory(coordinator)==entries and c.domain_identity(coordinator)==domain
                      and c.valid_session(adapter.session,coordinator,int(time.time()))==session_sha,
                      'sealed stop original proof/current sample or authority drift')
            locks()
            return proof,post
        first=sample()
        factual=stop_current_facts(note(f"run={run_id} phase=SIX: Record actual current compatible sealed stop effects, "
            "original closure, no unresolved interference and continuing reconciliation consent. "
            "Begin with STOP_CURRENT_FACTS_CONFIRMED: (or stop): "))
        c.require(sample()==first,'sealed stop proof/identity drift after facts')
        proof,post=first
        value={'binding':c.run_binding(start),'raw':{'kind':'ORIGINAL_SEALED_KNOWN_OUTCOME',
            'original_terminal_sha256':None,'original_start_sha256':c.digest(start),
            'original_preflight_sha256':start['preflight_sha256'],'inputs_sha256':start['inputs_sha256'],
            'reconciliation_session_sha256':session_sha,'proof_sha256':c.digest(proof),
            'outputs':post['outputs'],'operator_note':factual}}
        locks()
        c.require(c.ledger_inventory(coordinator)==entries and c.valid_session(adapter.session,coordinator,int(time.time()))==session_sha,
                  'sealed stop final ledger/expiry drift')
        c.save(path/'reconciliation.json',value)
        c.append_journal(coordinator,domain,run_id,'RECONCILED',c.digest(value),c.dir_identity(path))
    history(coordinator,initial)
    return 'ORIGINAL_SEALED_KNOWN_OUTCOME'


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
        initial=adapter.bundle['legacy']['initial_outputs']
        before_history=history(coordinator,initial,unresolved_last=run_id,return_h1=True)
        _,previous,_=before_history
        entry=entries[run_id];path=coordinator/'runs'/run_id;start=c.read_start(path)
        end=c.read(path/'terminal.json') if 'TERMINAL' in entry else None
        session_sha=c.valid_session(adapter.session,coordinator,int(time.time()))
        c.require(start['inputs_sha256']==adapter.session['inputs_sha256'],'changed reconciliation inputs')
        if 'SEALED' in entry and c.read(path/'run-proof.json')['raw'].get('terminal')==STOP_KIND:
            c.require(end is None,'actual UNKNOWN cannot become a sealed stop')
            return reconcile_sealed_stop_locked(adapter,run_id,domain,entries,before_history,session_sha)
        def original_proof():
            if 'EFFECTS' not in entry:
                outputs=no_effect_proof(path,start,entry)
                c.require(outputs==previous,'prior effects mismatch')
                return outputs,'PROVEN_PRE_EFFECT_NO_START',None
            c.require(end is None,'unknown effectful terminal not automatically reconciled')
            proof,post=verified_seal(path,start,entry)
            return post['outputs'],'ORIGINAL_SEALED_KNOWN_OUTCOME',c.digest(proof)
        outputs,kind,proof_sha=original_proof()
        def check_outputs():
            adapter.check_immutable()
            current=f.inspect_workspace(adapter.prepared/'workspace',adapter.inputs['expected_venv_sha256'],tuple(adapter.inputs['runtime']),o1=c.observation.is_o1(adapter.inputs))
            c.require(current==outputs and c.ledger_inventory(coordinator)==entries,'current effects/ledger drift')
            # Reconstruct the full prior chain and the original target proof
            # again before either append. A byte-only map cannot carry H1's
            # pending physical identity across a pre-effect resolution.
            c.require(history(coordinator,initial,unresolved_last=run_id,return_h1=True)==before_history
                      and original_proof()==(outputs,kind,proof_sha),
                      'current historical proof/identity drift')
            c.require(c.ledger_inventory(coordinator)==entries
                      and c.valid_session(adapter.session,coordinator,int(time.time()))==session_sha,
                      'current reconciliation ledger/authority drift')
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
    value=input('FACTS_REQUIRED (personal factual free text, NOT CONTINUE/STOP): '+prompt).strip()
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
        profile=verify_trusted_profile(self.inputs)
        verify_sdk_authority(bundle)
        c.require(owner.get('trusted_toolchain_sha256')==c.digest(profile), 'actual trusted toolchain consent missing')
        self.bundle_sha=bundle_sha
        self.bundle_path=bundle_path
        self.note=None; self.paths=None; self.control=None; self.package_check=None

    def enable_stop_recovery(self):
        require_stop_normal_authority(self.bundle)
        path=h1_private_child(self.prepared,str(self.bundle_path))
        value,sample=h1_json(path)
        c.require(value==self.bundle and sample['bytes']['sha256']==self.bundle_sha,'stop actual normal bundle drift')
        self.stop_authority_sample=sample
        self.stop_recovery_authorized=True

    def check_immutable(self):
        if getattr(self,'stop_recovery_authorized',False):
            require_stop_normal_authority(self.bundle)
            value,sample=h1_json(h1_private_child(self.prepared,str(self.bundle_path)))
            c.require(value==self.bundle and sample==self.stop_authority_sample,'stop actual normal authority drift')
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
        grant=c.session_one_use(self.session)
        rid=getattr(self,'requested_run_id',None)
        c.require(grant is None or rid is None or rid==grant['run_id'],'wrong approved prospective run ID')
        if self.note is None:
            self.note=note((f"run={rid} phase=SETUP: " if rid else "phase=PREFLIGHT: ")+'Current facts: actual prior effects compatible, no interference, continuing consent, selected runtime/Git inputs checked. Record factual note (or stop): ')
        reconciled,outputs=history(self.coordinator,self.bundle['legacy']['initial_outputs'])
        return {**{k:self.session[k] for k in ('inputs_sha256','host_sha256','qualification_sha256','owner_decision_sha256')},
                'inputs':self.inputs,'legacy_effects_sha256':self.inputs['legacy_sha256'],
                'live_checks_sha256':c.digest({'note':self.note,'reconciled':reconciled}),
                'prior_outputs':outputs,'reconciled':reconciled,
                **({'sdk_preflight':sdk_input_shape(self.inputs,required=True),
                    'one_use':c.session_one_use(self.session)} if 'sdk_identity' in self.inputs else {})}

    def bind_run(self, control, current):
        self.control=control
        c.save(control.path/'operator-note.json',{'binding':control.binding(),'raw':{'note':self.note}})
        if getattr(self,'stop_recovery_authorized',False):
            _,record=stop_bundle_context(self.coordinator,control.path,control.start,self.bundle_path,self.bundle_sha,
                                         control.start['started_epoch'])
            c.save(control.path/'stop-session.json',{'binding':control.binding(),'raw':record})

    def before_mixed_checkpoint(self,control,six):
        c.require(getattr(self,'stop_recovery_authorized',False) and control.phase=='SIX',
                  'stop checkpoint requires new normal authority')
        print(f"ACTION_REQUIRED run={control.start['run_id']} phase=SIX row=18/18 checkpoint=BEFORE_MIXED",flush=True)
        try:
            six['operator_admission']('SIX-to-MIXED',six['CASES'][0])
        except six['AdmissionDeclined'] as exc:
            # Only the explicit after-18 STOP is a known checkpoint candidate.
            c.require(exc.category=='STOP','explicit STOP required at after-SIX checkpoint')
            self.check_immutable();control.reserve();six['record_before_mixed_stop'](control)
            return False
        self.check_immutable();control.reserve()
        return True

    def after_stop(self,control):
        return stop_live_seal(self,control)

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
             FIRST_INSTALL_PROGRAM,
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
        backup_count={'INITIAL':0,'BEFORE':1,'OVERLAP_BEFORE':1,
                      'OVERLAP_DURING':2,'DURING_COMPLETE':2,'AFTER':3}[stage]
        backups=mixed_backup_inventory(control.path,control.binding(),backup_count)
        bound=raw_record(control,'mixed-git-input.json')
        c.require(mixed_directory_identities(root)==bound['directories'], 'MIXED directory identity drift')
        c.require(hash_file(git/'config',65536)==bound['config_sha256']
                  and not any(os.path.lexists(git/n) for n in ('hooks','objects/info/alternates','commondir','gitdir')), 'MIXED Git drift')
        fixed={name:digest for name,digest in f.fixed_paths(o1=c.observation.is_o1(self.inputs)).items() if name.startswith('py-direct/')}
        fixed['py-direct/expected-venv.json']=self.inputs['expected_venv_sha256']
        fixed['py-direct/test_native_overlap.py']=f.OVERLAP
        fixed['py-direct/safe.txt']=hashlib.sha256(safe).hexdigest()
        if started: fixed['py-direct/native-started.marker']=hashlib.sha256(b'STARTED\n').hexdigest()
        saw_name='py-direct/native-saw-during.marker'
        if saw is True: fixed[saw_name]=hashlib.sha256(b'SAW_DURING\n').hexdigest()
        generated={}
        if allow_generated:
            runtime=tuple(self.inputs['runtime'])
            generated={name:limit for name,limit in f.generated_paths(*runtime,o1=c.observation.is_o1(self.inputs)).items() if name.startswith('py-direct/')}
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
            # Only the independently verified bounded backup output tree is
            # excluded from the executable fixture walk. All other extras deny.
            if p==root and '.gateway-backups' in names:
                c.require(backup_count>0,'unexpected MIXED backup directory')
                names.remove('.gateway-backups')
            for name in names:
                q=p/name;c.dir_identity(q)
                c.require(str(q.relative_to(root)) in dirs,'unexpected MIXED directory')
            for name in files:
                q=p/name;rel=str(q.relative_to(root))
                if rel in fixed:
                    _,data,identity=f.file_identity(q,2*1024**2)
                    c.require(data['sha256']==fixed[rel],'MIXED fixture drift')
                    if c.observation.is_o1(self.inputs) and rel=='py-direct/conftest.py':
                        c.require(stat.S_IMODE(identity[2])==0o600,'MIXED overlay mode drift')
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
        c.require(mixed_backup_inventory(control.path,control.binding(),backup_count)==backups,
                  'MIXED backup inventory changed during admission')

    def verify_phase_inputs(self,control,phase):
        # Each phase uses only its own physically provisioned state.
        self.verify_private_state(control,phase,fresh=True)
        outputs=f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']),o1=c.observation.is_o1(self.inputs))
        if phase=='SIX':
            c.require(outputs=={}, 'unexpected generated output before SIX')
        else:
            self.verify_mixed_inputs(control,'INITIAL')

    def verify_active_inputs(self,control,phase,*,fresh=False,mixed_stage=None):
        def verify_current():
            self.check_immutable()
            self.verify_private_state(control,phase,fresh=fresh)
            if phase=='SIX':
                c.require(mixed_stage is None,'MIXED stage on SIX admission')
                f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']),o1=c.observation.is_o1(self.inputs))
            else:
                c.require(not fresh or mixed_stage=='INITIAL','wrong initial MIXED stage')
                self.verify_mixed_inputs(control,mixed_stage)
        verify_current()
        if phase=='MIXED':
            # If reserve collects a new human role observation, repeat the
            # same complete live checks once after the prompt. No new prompt
            # or effect is admitted on stale input; reserve then checks proof,
            # records and remaining time again.
            control.reserve(after_child_observation=verify_current)
        else:
            control.reserve()

    def before_phase(self,control,phase):
        self.check_immutable(); self.verify_phase_inputs(control,phase); control.reserve()
        c.save(control.path/('before-'+phase.lower()+'.json'),{'binding':control.binding(),'raw':{'note':note(f"run={control.start['run_id']} phase={phase}: Current consent, inputs, no unresolved effects/interference: ")}})
        if phase=='MIXED' and 'sdk_identity' in self.inputs:
            self.check_immutable()
            verify_sdk_phase_records(control.path,control.start,'SIX')
        control.reserve()

    def post_effects(self,control,terminal):
        self.check_immutable(); control.reserve(0)
        outputs=f.inspect_workspace(self.prepared/'workspace',self.inputs['expected_venv_sha256'],tuple(self.inputs['runtime']),o1=c.observation.is_o1(self.inputs))
        value={'terminal':terminal,'outputs':outputs,'operator_note':note(f"run={control.start['run_id']} phase={control.phase}: Record observed terminal and compatible current effects (not descendant cleanup proof): ")}
        control.reserve(0)
        c.save(control.path/'post-effects.json',{'binding':control.binding(),'raw':value})
        proof=collect_run_proof(control.path,control.start,terminal,control.phase)
        control.seal_proof({'binding':control.binding(),'raw':proof})

    def after_phases(self,control):
        self.post_effects(control,'COMPLETED')

    def after_failure(self,control):
        self.post_effects(control,'FAILED')
