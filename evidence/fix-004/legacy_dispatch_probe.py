#!/usr/bin/env python3
"""T0-only synthetic baseline. No product imports, process launches or Mac access."""
from pathlib import Path
import hashlib
import os
import re
import stat
import sys
import tempfile
from types import SimpleNamespace
from contextlib import contextmanager

HERE = Path(__file__).resolve().parent.parent/'rc119-fix004-t0-baseline'
PINS = {
    'hash_file_excerpt.py': '1dbbc5e338ef698edcc8433d4666e87a4677bc7f8ffbbcd7253b8929a9251d66',
    'startup_directory_excerpt.py': '8b7130205c74d99c90e623d994881cf3d8a38711f49d06af2e265382e159feeb',
    'python_startup_excerpt.py': '6ef20756ce93997dbb838e80887f79ddac76aad43984680a8377dbd3f6b1a999',
}
class Denied(Exception):
    pass

def require(ok, reason):
    if not ok:
        raise Denied(reason)

c = SimpleNamespace(require=require, is_digest=lambda x: isinstance(x,str) and re.fullmatch(r'[0-9a-f]{64}',x) is not None)
for name, expected in PINS.items():
    source = (HERE/name).read_bytes()
    assert hashlib.sha256(source).hexdigest() == expected, name
    if name=='python_startup_excerpt.py':
        anchor=b'    required=set()\n    archives=set()\n'
        assert source.count(anchor)==1
        source=source.replace(anchor,b'    if \'homebrew_startup\' in inputs:\n        return verify_homebrew_startup(inputs, paths, pins)\n'+anchor)
    exec(compile(source, str(HERE/name), 'exec'), globals())
exec(compile((HERE.parent/'rc119-fix004-dev/startup_block.py').read_bytes(),'startup_block.py','exec'),globals())
print('SOURCE_EXCERPTS_SHA256_MATCH=3/3')
print('PLATFORM=' + sys.platform + ' PYTHON=' + sys.version.split()[0])
print('SCOPE=SYNTHETIC_FILESYSTEM_EXACT_EXCERPTS_WITH_REQUIRE_STUB')

@contextmanager
def model():
    with tempfile.TemporaryDirectory(prefix='fix004-baseline-') as tmp:
        root=Path(tmp).resolve()
        base=root/'brew'/'python'/'3.14.7'/'Frameworks'/'Python.framework'/'Versions'/'3.14'
        prefixes={'service_python':root/'service','s3_python':root/'s3','pipenv_interpreter':root/'brew'/'pipenv'/'2026.7.1'/'libexec'}
        cfg_roles={'service_python':'service_pyvenv','s3_python':'s3_pyvenv','pipenv_interpreter':'pipenv_pyvenv'}
        paths={}; pins={}; startup={}
        def mkdir(path):
            path.mkdir(parents=True,exist_ok=True)
            return path
        def add_root(path):
            mkdir(path)
            startup[str(path)]={}
            return path
        mkdir(base/'bin'); real=base/'bin'/'python3.14'; real.write_bytes(b'INERT SYNTHETIC FILE\n')
        add_root(base/'lib'/'python3.14'); add_root(base/'lib'/'python3.14'/'site-packages')
        for role, prefix in prefixes.items():
            mkdir(prefix/'bin'); executable=prefix/'bin'/'python'; executable.symlink_to(real)
            cfg=prefix/'pyvenv.cfg'; cfg.write_text(f'home = {base}/bin\ninclude-system-site-packages = false\n')
            paths[role]=executable; pins[role]={'resolved':str(real)}; paths[cfg_roles[role]]=cfg
            add_root(prefix/'lib'/'python3.14'); site=add_root(prefix/'lib'/'python3.14'/'site-packages')
            if role != 'pipenv_interpreter':
                mkdir(site/'pytest'); paths['service_pytest' if role=='service_python' else 's3_pytest']=site/'pytest'/'__init__.py'
        wrapper=prefixes['pipenv_interpreter']/'bin'/'pipenv'; wrapper.write_bytes(b'INERT SYNTHETIC WRAPPER\n'); pins['pipenv']={'resolved':str(wrapper)}
        startup[str(wrapper.parent)]={}
        yield SimpleNamespace(root=root, base=base, prefixes=prefixes, paths=paths, pins=pins, inputs={'startup':startup,'startup_archives':{}}, startup=startup)

def change_cfg(m, role, value):
    cfg=m.paths[role]
    cfg.write_text(f'home = {m.base}/bin\ninclude-system-site-packages = {value}\n')

def lib_alias(m):
    (m.prefixes['pipenv_interpreter']/'lib64').symlink_to('lib',target_is_directory=True)

def site_alias(m):
    site=m.base/'lib'/'python3.14'/'site-packages'
    site.rmdir()
    target=m.root/'brew'/'python'/'3.14.7'/'lib'/'python3.14'/'site-packages'
    target.mkdir(parents=True)
    site.symlink_to(os.path.relpath(target,site.parent),target_is_directory=True)
    m.startup[str(target)]={}

def pin_selector(m, role, name, data):
    site=m.prefixes[role]/'lib'/'python3.14'/'site-packages'
    path=site/name
    path.write_text(data)
    m.startup[str(site)][name]=hashlib.sha256(path.read_bytes()).hexdigest()
    return path

def unexpected_selector(m):
    site=m.prefixes['pipenv_interpreter']/'lib'/'python3.14'/'site-packages'
    (site/'extra.pth').write_text('INERT\n')

def known_selector(m):
    pin_selector(m,'pipenv_interpreter','sitecustomize.py','# inert known source; not executed\n')

def drift_selector(m):
    pin_selector(m,'pipenv_interpreter','sitecustomize.py','# known\n').write_text('# changed\n')

def unknown_pth_target(m):
    pin_selector(m,'pipenv_interpreter','paths.pth','extra\n')

def known_pth_target(m):
    p=pin_selector(m,'pipenv_interpreter','paths.pth','extra\n')
    m.startup[str(p.parent/'extra')]=None

def absent_root_appears(m):
    p=m.root/'optional';m.startup[str(p)]=None;p.mkdir()

def alternate_cfg(m):
    (m.prefixes['pipenv_interpreter']/'bin'/'pyvenv.cfg').write_text('include-system-site-packages = false\n')

def missing_inventory(m):
    del m.startup[str(m.base/'lib'/'python3.14')]

def duplicate_cfg(m):
    cfg=m.paths['pipenv_pyvenv']; cfg.write_text(cfg.read_text()+'include-system-site-packages = false\n')

def run_case(name, mutate, expected, kind):
    with model() as m:
        mutate(m)
        try:
            verify_python_startup(m.inputs,m.paths,m.pins)
        except Denied as e:
            observed=str(e)
        else:
            observed='ALLOW'
        assert observed==expected, (name,expected,observed)
        print(f'{kind} {name}: {observed}')

cases=[
    ('isolated_normal',lambda m:None,'ALLOW','ADJACENT'),
    ('pipenv_system_site_true',lambda m:change_cfg(m,'pipenv_pyvenv','true'),'venv system site packages not disabled','COMPAT_RED'),
    ('pipenv_lib64_same_install_alias',lib_alias,'redirected Python lib root','COMPAT_RED'),
    ('base_framework_site_alias',site_alias,'bad selected startup directory','COMPAT_RED'),
    ('service_system_site_true',lambda m:change_cfg(m,'service_pyvenv','true'),'venv system site packages not disabled','ADJACENT'),
    ('s3_system_site_true',lambda m:change_cfg(m,'s3_pyvenv','true'),'venv system site packages not disabled','ADJACENT'),
    ('known_sitecustomize',known_selector,'ALLOW','ADJACENT'),
    ('changed_sitecustomize',drift_selector,'startup selector drift','ADJACENT'),
    ('unknown_pth',unexpected_selector,'startup selector drift','ADJACENT'),
    ('unbound_pth_target',unknown_pth_target,'unbound .pth target','ADJACENT'),
    ('bound_absent_pth_target',known_pth_target,'ALLOW','ADJACENT'),
    ('optional_root_appears',absent_root_appears,'new startup path','ADJACENT'),
    ('shadow_cfg',alternate_cfg,'executable-directory pyvenv.cfg not qualified','ADJACENT'),
    ('missing_startup_inventory',missing_inventory,'missing startup inventory','ADJACENT'),
    ('duplicate_system_site_key',duplicate_cfg,'venv system site packages not disabled','ADJACENT'),
]
for case in cases:
    run_case(*case)
print('COMPATIBILITY_RED_REPRODUCED=3/3')
print('ADJACENT_BASELINE_EXPECTED=12/12')
print('FIX004_LEGACY_DISPATCH_ADJACENT=PASS')
print('NATIVE=NOT_RUN')
