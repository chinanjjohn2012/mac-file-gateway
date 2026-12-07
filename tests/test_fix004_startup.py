"""Concentrated synthetic filesystem T0. No product/native/selector execution.

Use against exact FIX-004 module if FIX004_PACKAGE points to it; standalone
mode executes the exact changed block with verified FIX-003 excerpts.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
DESIGN = '31e70613fc5411aa7278d4df21e4be60ef0c9cf3'
OLD_DESIGN = '6e00a3bafca878265ba1e6ed5e7d739d2a3b08c2'
BASELINE = HERE.parent/'rc119-fix004-t0-baseline'


def require(ok, reason):
    if not ok: raise ValueError(reason)


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def load():
    package = os.environ.get('FIX004_PACKAGE') or str(HERE.parent/'package')
    if (Path(package)/'repeatable_dev_local.py').is_file():
        sys.path.insert(0, package)
        import repeatable_dev_local as module
        return vars(module), 'FULL_MODULE'
    ns = {'Path':Path, 'os':os, 'stat':stat, 're':re, 'hashlib':hashlib,
          'c': SimpleNamespace(DESIGN=DESIGN,require=require,is_digest=lambda x:type(x) is str and re.fullmatch(r'[0-9a-f]{64}',x) is not None)}
    expected = {'hash_file_excerpt.py':'1dbbc5e338ef698edcc8433d4666e87a4677bc7f8ffbbcd7253b8929a9251d66',
                'startup_directory_excerpt.py':'8b7130205c74d99c90e623d994881cf3d8a38711f49d06af2e265382e159feeb',
                'python_startup_excerpt.py':'6ef20756ce93997dbb838e80887f79ddac76aad43984680a8377dbd3f6b1a999'}
    for name, digest in expected.items():
        p=BASELINE/name
        assert sha(p)==digest
        raw=p.read_bytes()
        if name=='python_startup_excerpt.py':
            anchor=b'    required=set()\n    archives=set()\n'
            assert raw.count(anchor)==1
            raw=raw.replace(anchor,b'    if \'homebrew_startup\' in inputs:\n        return verify_homebrew_startup(inputs, paths, pins)\n'+anchor)
        exec(compile(raw,str(p),'exec'),ns)
    p=HERE/'startup_block.py'
    exec(compile(p.read_bytes(),str(p),'exec'),ns)
    return ns, 'EXACT_CHANGED_BLOCK_WITH_VERIFIED_BASELINE_EXCERPTS'


NS, MODE = load()
print('T0_SCOPE='+MODE, flush=True)
print('NATIVE=NOT_RUN', flush=True)

@contextmanager
def fixture(*, integrated=False):
    # Nonroot private home, not sticky or shared writable parent.
    with tempfile.TemporaryDirectory(prefix='fix004-t0-',dir=Path.home()) as d:
        top=Path(d).resolve(); brew=top/'brew'; user=top/'user'; system=top/'Library/Python/3.14/site-packages'
        old_home=os.environ['HOME']; old_brew=NS['BREW_ROOT']; old_system=NS['MAC_LIBRARY_SITE']
        os.environ['HOME']=str(user);NS['BREW_ROOT']=brew;NS['MAC_LIBRARY_SITE']=system
        try:
            def mkdir(p):p.mkdir(parents=True,exist_ok=True);return p
            def write(p,b):mkdir(p.parent);p.write_bytes(b);return p
            cellar=brew/'Cellar/python@3.14/3.14.7'; base=cellar/'Frameworks/Python.framework/Versions/3.14'
            pvenv=brew/'Cellar/pipenv/2026.7.1/libexec'; opt=brew/'opt/python@3.14'
            base_exe=write(base/'bin/python3.14',b'INERT-INTERPRETER')
            mkdir(cellar/'bin');mkdir(opt.parent);opt.symlink_to('../Cellar/python@3.14/3.14.7',target_is_directory=True)
            base_std=mkdir(base/'lib/python3.14');cellar_site=mkdir(cellar/'lib/python3.14/site-packages');base_site=base_std/'site-packages'
            base_site.symlink_to('../../../../../../lib/python3.14/site-packages',target_is_directory=True)
            global_site=brew/'lib/python3.14/site-packages';mkdir(global_site.parent);global_site.symlink_to(cellar_site,target_is_directory=True)
            sc=write(base_std/'sitecustomize.py',(HERE/'sitecustomize-reference.py').read_bytes())
            site_py=write(base_std/'site.py',b'# inert synthetic base site source\n')
            mkdir(base_std/'lib-dynload');mkdir(user/'Library/Python/3.14/lib/python/site-packages');mkdir(system)
            cert=mkdir(brew/'Cellar/certifi/2026.1/lib/python3.14/site-packages')
            (brew/'opt/certifi').symlink_to('../Cellar/certifi/2026.1',target_is_directory=True)
            cert_pkg=write(cert/'certifi/__init__.py',b'# inert certificate source\n')
            service=top/'service'; s3=(top/'prepared/workspace/py-pipenv/.venv' if integrated else top/'s3'); prefixes={'service_python':service,'s3_python':s3,'pipenv_interpreter':pvenv}
            paths={'base_python':base_exe};pins={};startup={};archives={};dirs={}
            def bind(p):
                dirs[str(p)]=NS['startup_directory_trace'](p)
                return dirs[str(p)]['resolved']
            def inventory(p):
                real=bind(p)
                startup[str(p)]=None if real is None else {q.name:sha(q) for q in Path(real).iterdir() if q.name.endswith('.pth') or q.name in ('sitecustomize.py','usercustomize.py')}
                return str(p)
            def lib_roots(prefix):
                result=[]
                for lib in (prefix/'lib',prefix/'lib64'):
                    bind(lib);archives[str(lib/'python314.zip')]=None
                    for name in ('python3.14','python3.14/site-packages','python3.14/lib-dynload'):
                        result.append(inventory(lib/name))
                return result
            def pin(role,p):
                paths[role]=p; pins[role]={'path':str(p),'resolved':str(p.resolve(strict=True)),'sha256':sha(p.resolve(strict=True))}
            pin('base_python',base_exe)
            cfg_roles={'service_python':'service_pyvenv','s3_python':'s3_pyvenv','pipenv_interpreter':'pipenv_pyvenv'}
            for role,prefix in prefixes.items():
                mkdir(prefix/'bin');exe=prefix/'bin/python';exe.symlink_to(base_exe);pin(role,exe)
                cfg=write(prefix/'pyvenv.cfg',f'home = {opt/"bin" if role=="pipenv_interpreter" else base/"bin"}\ninclude-system-site-packages = {"true" if role=="pipenv_interpreter" else "false"}\n'.encode());pin(cfg_roles[role],cfg)
                mkdir(prefix/'lib/python3.14/site-packages')
            (pvenv/'lib64').symlink_to('lib',target_is_directory=True)
            psite=pvenv/'lib/python3.14/site-packages';ssite=service/'lib/python3.14/site-packages';s3site=s3/'lib/python3.14/site-packages'
            for name in ('distutils-precedence.pth','homebrew_deps.pth'):write(psite/name,(HERE/name).read_bytes())
            pp=write(psite/'pipenv/__init__.py',b'# inert pipenv\n');dh=write(psite/'_distutils_hack/__init__.py',b'# inert distutils source\n')
            pin('pipenv',write(pvenv/'bin/pipenv',b'#!'+str(pvenv/'bin/python').encode()+b'\n# inert wrapper\n'))
            for role,site,module in (('service_pytest',ssite,'pytest'),('httpx2',ssite,'httpx2'),('uvicorn',ssite,'uvicorn'),('mcp',ssite,'mcp'),('s3_pytest',s3site,'pytest')):
                pin(role,write(site/module/'__init__.py',('# inert '+role+'\n').encode()))
            assert sha(sc)==NS['BREW_SELECTOR_HASHES']['sitecustomize.py']
            for name in ('distutils-precedence.pth','homebrew_deps.pth'):assert sha(psite/name)==NS['BREW_SELECTOR_HASHES'][name]
            opt_base=opt/'Frameworks/Python.framework/Versions/3.14';bind(opt);bind(opt_base)
            base_roots=lib_roots(base)+lib_roots(opt_base)
            system_roots=[inventory(cellar_site),inventory(global_site),inventory(system),inventory(user/'Library/Python/3.14/lib/python/site-packages'),inventory(user/'.local/lib/python3.14/site-packages')]
            cert_root=inventory(brew/'opt/certifi/lib/python3.14/site-packages')
            split_roots=[inventory(brew/'opt'/n/'libexec') for n in ('python-tk@3.14','python-gdbm@3.14')]
            wrapper_root=inventory(pvenv/'bin');role_roots={}
            for role,prefix in prefixes.items():
                bind(prefix);bind(prefix/'bin');bind(opt/'bin' if role=='pipenv_interpreter' else base/'bin');role_roots[role]=lib_roots(prefix)
            common=[n for n in base_roots if not n.endswith('/site-packages')]+split_roots
            contexts={
                'service':common+role_roots['service_python'], 'direct':common+role_roots['service_python'],
                's3':common+role_roots['s3_python'],
                'pipenv':common+role_roots['pipenv_interpreter']+[wrapper_root]+[n for n in base_roots if n.endswith('/site-packages')]+system_roots+[cert_root],
            }
            contexts={k:list(dict.fromkeys(v)) for k,v in contexts.items()}
            selected={
                'service':{'pytest':paths['service_pytest'],'httpx2':paths['httpx2'],'uvicorn':paths['uvicorn'],'mcp':paths['mcp'],'sitecustomize':sc},
                'direct':{'pytest':paths['service_pytest'],'sitecustomize':sc},'s3':{'pytest':paths['s3_pytest'],'sitecustomize':sc},
                'pipenv':{'pipenv':pp,'_distutils_hack':dh,'sitecustomize':sc,'certifi':cert_pkg},
            }
            sources={}
            for ctx,mods in selected.items():
                mods['site']=site_py
                sources[ctx]={}
                for module,p in mods.items():
                    sources[ctx][module]={'path':str(p),'sha256':sha(p)}
                    if p.name=='__init__.py':bind(p.parent)
                    bind(p.parent/'__pycache__')
            profile={'design':DESIGN,'kind':NS['BREW_PROFILE'],'directories':dirs,'contexts':contexts,'sources':sources,'caches':{}}
            inputs={'homebrew_startup':profile,'startup':startup,'startup_archives':archives}
            yield SimpleNamespace(top=top,brew=brew,user=user,system=system,base=base,base_std=base_std,base_site=base_site,cellar_site=cellar_site,pvenv=pvenv,psite=psite,service=service,s3=s3,sc=sc,dh=dh,cert=cert,paths=paths,pins=pins,inputs=inputs,profile=profile,bind=bind,inventory=inventory,write=write)
        finally:
            os.environ['HOME']=old_home;NS['BREW_ROOT']=old_brew;NS['MAC_LIBRARY_SITE']=old_system


class TestHomebrew(unittest.TestCase):
    def check(self,m):NS['verify_python_startup'](m.inputs,m.paths,m.pins)
    def deny(self,mutate):
        with fixture() as m:
            mutate(m)
            with self.assertRaises((ValueError,OSError,RuntimeError,KeyError,TypeError)):self.check(m)
    def test_exact_current_layout_all_three(self):
        with fixture() as m:self.check(m)
    def test_alias_replaced_same_target(self):
        def mutate(m):
            p=m.pvenv/'lib64'; p.rename(p.with_name('old-link'));p.symlink_to('lib')
        self.deny(mutate)
    def test_alias_raw_target_changed(self):
        def mutate(m):
            p=m.pvenv/'lib64';p.unlink();p.symlink_to('./lib')
        self.deny(mutate)
    def test_wrong_lib_target(self):
        def mutate(m):
            p=m.pvenv/'lib64';p.unlink();p.symlink_to(m.service/'lib')
        self.deny(mutate)
    def test_unapproved_intermediate_link(self):
        def mutate(m):
            p=m.brew/'opt/certifi';p.unlink();p.symlink_to(m.service)
        self.deny(mutate)
    def test_replaced_same_byte_directory(self):
        def mutate(m):
            import shutil
            p=m.cellar_site;p.rename(p.with_name('old-site'));shutil.copytree(p.with_name('old-site'),p)
        self.deny(mutate)
    def test_dangling_link(self):
        def mutate(m):
            p=m.brew/'opt/certifi';(m.brew/'Cellar/certifi/2026.1').rename(m.brew/'Cellar/certifi/old')
        self.deny(mutate)
    def test_loop(self):
        def mutate(m):
            p=m.base_site;p.unlink();p.symlink_to(p)
        self.deny(mutate)
    # Rev1.7 replaces the old exclusive-writer rejection oracle.
    def test_installed_group_writable_directory(self):
        with fixture() as m:
            m.cellar_site.chmod(0o775)
            self.check(m)
    def test_optional_split_root_appears(self):self.deny(lambda m:(m.brew/'opt/python-tk@3.14/libexec').mkdir(parents=True))
    def test_unbound_user_context(self):self.deny(lambda m:m.profile['contexts']['pipenv'].remove(str(m.user/'Library/Python/3.14/lib/python/site-packages')))
    def test_user_competing_source(self):self.deny(lambda m:m.write(m.user/'Library/Python/3.14/lib/python/site-packages/pipenv/__init__.py',b'# competing'))
    def test_user_customization(self):self.deny(lambda m:m.write(m.user/'Library/Python/3.14/lib/python/site-packages/usercustomize.py',b'# unknown'))
    def test_new_certifi_selector(self):self.deny(lambda m:m.write(m.cert/'new.pth',b'import unknown\n'))
    def test_sitecustomize_drift(self):self.deny(lambda m:m.sc.write_bytes(b'# changed'))
    def test_distutils_drift(self):self.deny(lambda m:m.dh.write_bytes(b'# changed'))
    def test_missing_effect_source(self):self.deny(lambda m:m.profile['sources']['pipenv'].pop('_distutils_hack'))
    def test_unknown_pth_even_if_pinned(self):
        def mutate(m):
            p=m.write(m.psite/'new.pth',b'import unknown\n')
            m.inputs['startup'][str(m.psite)]['new.pth']=sha(p)
            m.inputs['startup'][str(m.pvenv/'lib64/python3.14/site-packages')]['new.pth']=sha(p)
        self.deny(mutate)
    def test_unapproved_user_link(self):
        def mutate(m):
            p=m.user/'Library/Python/3.14/lib/python/site-packages';p.rmdir();p.symlink_to(m.cellar_site)
        self.deny(mutate)
    def test_alternate_cfg(self):self.deny(lambda m:m.write(m.pvenv/'bin/pyvenv.cfg',b'include-system-site-packages = false\n'))
    def test_service_and_s3_true(self):
        for role in ('service_pyvenv','s3_pyvenv'):
            with self.subTest(role=role):
                def mutate(m):
                    p=m.paths[role];p.write_text(p.read_text().replace('false','true'));m.pins[role]['sha256']=sha(p)
                self.deny(mutate)
    def test_unrelated_root(self):
        def mutate(m):
            p=m.top/'unrelated';p.mkdir();m.inventory(p)
        self.deny(mutate)
    def test_environment_selector(self):
        with fixture() as m:
            os.environ['SETUPTOOLS_USE_DISTUTILS']='stdlib'
            try:
                with self.assertRaises(ValueError):self.check(m)
            finally:os.environ.pop('SETUPTOOLS_USE_DISTUTILS')
    def test_duplicate_whitespace_cfg(self):
        def mutate(m):
            p=m.paths['service_pyvenv'];p.write_text(p.read_text()+'  include-system-site-packages = true\n');m.pins['service_pyvenv']['sha256']=sha(p)
        self.deny(mutate)
    def test_base_site_source_drift(self):self.deny(lambda m:(m.base_std/'site.py').write_bytes(b'# changed'))
    def test_old_design_profile(self):self.deny(lambda m:m.profile.update(design=OLD_DESIGN))
    def test_wrong_profile(self):self.deny(lambda m:m.profile.update(kind='any-homebrew'))
    def test_missing_alias_trace(self):self.deny(lambda m:m.profile['directories'].pop(str(m.pvenv/'lib64')))
    def test_unknown_cache(self):self.deny(lambda m:m.write(m.dh.parent/'__pycache__/__init__.cpython-314.pyc',b'inert'))
    def test_known_cache(self):
        with fixture() as m:
            p=m.write(m.dh.parent/'__pycache__/__init__.cpython-314.pyc',b'inert reviewed synthetic cache')
            m.bind(p.parent);m.profile['caches'][str(p)]=sha(p);self.check(m)
    def test_new_archive(self):self.deny(lambda m:m.write(m.base/'lib/python314.zip',b'inert'))
    def test_missing_source(self):self.deny(lambda m:m.dh.unlink())
    def test_admission_revalidation(self):
        with fixture() as m:
            self.check(m);m.sc.write_bytes(b'# changed after confirmation')
            with self.assertRaises(ValueError):self.check(m)

if __name__=='__main__':unittest.main(verbosity=2)
