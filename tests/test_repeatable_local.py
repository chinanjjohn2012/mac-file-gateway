"""T0 adapter, input pins and launch boundary. All foreign calls are trapped.
Actual package CLI is tested separately by the isolated trusted base runner.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_local as l
import repeatable_dev_entry as e
import repeatable_dev_workflow as w
import test_repeatable_dev_workflow as old


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path,raw,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    path.write_bytes(raw)
    path.chmod(mode)
    return path


def trusted_profile():
    return {'design':c.DESIGN,'kind':l.TRUSTED_TOOLCHAIN_KIND,'scope':l.TRUSTED_TOOLCHAIN_SCOPE,
            'installations':{role:{'version':'synthetic-1','provenance':'inert test installation'} for role in l.TOOL_ROLES},
            'note':'Synthetic declared trust in the exact inert installations.'}


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='rev15-local-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.p=self.root/'prepared'; self.p.mkdir(mode=0o700)
        self.coord=self.p/'rev15-control'; self.coord.mkdir(mode=0o700)
        (self.coord/'runs').mkdir(mode=0o700)
        put(self.coord/'owner.lock',b'')
        put(self.coord/c.JOURNAL,b'')
        self.trap=patch('subprocess.Popen',side_effect=AssertionError('unexpected foreign operation'))
        self.trap.start();self.addCleanup(self.trap.stop)

    def source(self):
        src=self.p/'source';src.mkdir(mode=0o700); (src/'.git').mkdir(mode=0o700)
        rows=[]
        for i in range(442):
            name=f'f{i:03d}'; raw=f'fixed {i}\n'.encode()
            put(src/name,raw);rows.append(f'{sha(raw)}  ./{name}\n')
        data=''.join(rows).encode();put(src/'MANIFEST.sha256',data)
        blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        return src,blob,data

    def test_source_exact_set_and_drift(self):
        src,blob,data=self.source()
        with patch.object(l,'MANIFEST_BLOB',blob):
            self.assertEqual(l.verify_source(src),sha(data))
            put(src/'ignored.py',b'unknown')
            with self.assertRaisesRegex(ValueError,'unexpected file'):
                l.verify_source(src)
            (src/'ignored.py').unlink()
            put(src/'f000',b'changed')
            with self.assertRaisesRegex(ValueError,'source drift'):
                l.verify_source(src)

    def test_source_manifest_link_denied(self):
        src,blob,data=self.source();target=put(self.root/'manifest',data)
        (src/'MANIFEST.sha256').unlink();(src/'MANIFEST.sha256').symlink_to(target)
        with patch.object(l,'MANIFEST_BLOB',blob),self.assertRaisesRegex(ValueError,'unsafe source manifest'):
            l.verify_source(src)

    def test_legacy_readonly_absence_not_qualification(self):
        before=l.legacy_inventory(self.p)
        self.assertTrue(all(v['kind']=='ABSENT' for v in before.values()))
        self.assertEqual(before,l.legacy_inventory(self.p))
        self.assertEqual(set(p.name for p in self.p.iterdir()),{'rev15-control'})

    def test_legacy_redirect_parent_denied(self):
        elsewhere=self.root/'other';elsewhere.mkdir(mode=0o700)
        (self.p/'private').symlink_to(elsewhere,target_is_directory=True)
        with self.assertRaises(ValueError):
            l.legacy_inventory(self.p)

    def pins(self):
        service=self.root/'service';s3=self.p/'workspace/py-pipenv/.venv'
        def executable(path):
            return put(path,b'not an actual tool\n',0o700)
        paths={'base_python':executable(self.root/'base/bin/python'),
            'service_python':executable(service/'bin/python'), 'pipenv':executable(self.root/'tools/pipenv'),
            'go':executable(self.root/'tools/go'),'git':executable(self.root/'tools/git'),
            's3_python':executable(s3/'bin/python')}
        s3.chmod(0o700)
        paths['product_git']=paths['git']
        paths['pipenv_interpreter']=executable(self.root/'pipenv-env/bin/python')
        put(paths['pipenv'], ('#!'+str(paths['pipenv_interpreter'])+'\n').encode(),0o700)
        paths['pipenv_entry']=put(self.root/'pipenv-env/lib/python3.13/site-packages/pipenv/__init__.py',b'inert pipenv\n')
        paths['pipenv_pyvenv']=put(self.root/'pipenv-env/pyvenv.cfg',('home = '+str(paths['base_python'].parent)+'\ninclude-system-site-packages = true\n').encode())
        (self.p/'workspace/go-project').mkdir(mode=0o700)
        real_which=l.shutil.which
        lookup=patch.object(l.shutil,'which',side_effect=lambda name,path=None: str(paths['product_git']) if path is not None else real_which(name))
        lookup.start();self.addCleanup(lookup.stop)
        cfg=('home = '+str(paths['base_python'].parent)+'\ninclude-system-site-packages = false\n').encode()
        paths['service_pyvenv']=put(service/'pyvenv.cfg',cfg)
        paths['s3_pyvenv']=put(s3/'pyvenv.cfg',cfg)
        for role,env,name in (('service_pytest',service,'pytest'),('s3_pytest',s3,'pytest'),('httpx2',service,'httpx2'),('uvicorn',service,'uvicorn'),('mcp',service,'mcp')):
            paths[role]=put(env/'lib/python3.13/site-packages'/name/'__init__.py',b'synthetic\n')
        tool=put(self.p/'private/mvp-exec-tools.json',json.dumps({'executables':{'python':str(paths['service_python']),'pipenv':str(paths['pipenv']),'go':str(paths['go'])}}).encode())
        expect=put(self.p/'workspace/py-direct/expected-venv.json',json.dumps({'prefix':str(service),'invocation':str(paths['service_python'])}).encode())
        home=self.root/'home';home.mkdir(mode=0o700)
        cfgs={str(p):None for p in (home/'.gitconfig',home/'.config/git/config',Path('/etc/gitconfig'),Path('/usr/local/etc/gitconfig'),Path('/opt/homebrew/etc/gitconfig'),self.p/'source/.git/config')}
        for p in list(cfgs):
            if os.path.lexists(p):
                cfgs[p]=l.hash_file(Path(p))
        system=str(paths['git'].parent.parent/'etc/gitconfig');cfgs[system]=None
        inputs={'pins':{k:{'path':str(v),'resolved':str(v),'sha256':sha(v.read_bytes())} for k,v in paths.items()},
            'trusted_toolchain':trusted_profile(),
            'git_configs':cfgs,'git_system_configs':{'git':system,'product_git':system},'tools_sha256':sha(tool.read_bytes()),'expected_venv_sha256':sha(expect.read_bytes())}
        return inputs,paths,home

    def test_exact_tool_venv_pins_and_no_relocation(self):
        inputs,paths,home=self.pins()
        with patch.dict(os.environ,{'HOME':str(home),'PATH':str(paths['git'].parent)},clear=True):
            self.assertEqual(l.verify_pins(inputs,self.p),paths)
            put(paths['s3_python'],b'drift',0o700)
            with self.assertRaisesRegex(ValueError,'source bytes drift'):
                l.verify_pins(inputs,self.p)

    def test_trusted_installed_startup_hook_allowed(self):
        inputs,paths,home=self.pins()
        put(paths['service_pytest'].parent.parent/'ordinary.pth',b'import inert_never_executed\n')
        with patch.dict(os.environ,{'HOME':str(home),'PATH':str(paths['git'].parent)},clear=True):
            self.assertEqual(l.verify_pins(inputs,self.p),paths)

    def test_venv_system_site_refuses_even_with_updated_pin(self):
        inputs,paths,home=self.pins(); p=paths['s3_pyvenv'];raw=b'include-system-site-packages = true\n';put(p,raw);inputs['pins']['s3_pyvenv']['sha256']=sha(raw)
        with patch.dict(os.environ,{'HOME':str(home),'PATH':str(paths['git'].parent)},clear=True),self.assertRaisesRegex(ValueError,'system site packages'):
            l.verify_pins(inputs,self.p)

    def test_new_git_config_refuses(self):
        inputs,paths,home=self.pins();put(home/'.gitconfig',b'[core]\n')
        with patch.dict(os.environ,{'HOME':str(home),'PATH':str(paths['git'].parent)},clear=True),self.assertRaisesRegex(ValueError,'unqualified Git config'):
            l.verify_pins(inputs,self.p)

    def test_pipenv_script_interpreter_bound(self):
        inputs,paths,home=self.pins()
        with patch.dict(os.environ,{'HOME':str(home),'PATH':str(paths['git'].parent)},clear=True):
            self.assertEqual(l.verify_pins(inputs,self.p),paths)
            raw=b'#!/usr/bin/env python\n'
            put(paths['pipenv'],raw,0o700)
            inputs['pins']['pipenv']['sha256']=sha(raw)
            with self.assertRaisesRegex(ValueError,'unbound Pipenv interpreter'):
                l.verify_pins(inputs,self.p)

    def test_environment_selectors(self):
        with patch.dict(os.environ,{'PATH':'/usr/bin:/bin','HOME':'/safe'},clear=True):
            l.check_environment('/usr/bin:/bin')
            os.environ['PYTHONPATH']='/not-read'
            with self.assertRaisesRegex(ValueError,'ambient selector'):
                l.check_environment('/usr/bin:/bin')
        with patch.dict(os.environ,{'PATH':'.:/bin'},clear=True),self.assertRaisesRegex(ValueError,'unsafe PATH'):
            l.check_environment('.:/bin')

    def test_bundle_missing_actual_approval_refuses(self):
        inputs={'prepared_root':str(self.p),'package_sha256':'a'*64}
        owner={'decision':'NOT_AUTHORIZED'}; qualification={}; legacy={}
        session={'inputs_sha256':c.digest(inputs),'owner_decision_sha256':c.digest(owner),'qualification_sha256':c.digest(qualification)}
        bundle={'inputs':inputs,'session':session,'owner':owner,'qualification':qualification,'legacy':legacy}
        with self.assertRaisesRegex(ValueError,'actual separately approved session'):
            l.LocalAdapter(self.p,self.coord,bundle,c.digest(bundle),self.root,'a'*64)

    def test_bootstrap_bundle_bytes_and_canonical(self):
        data={'a':1};raw=c.canonical_bytes(data);p=put(self.root/'bundle.json',raw)
        self.assertEqual(e.load_bundle(p,sha(raw)),data)
        with self.assertRaisesRegex(ValueError,'wrong approved bundle'):
            e.load_bundle(p,'b'*64)
        raw=b'{ "a": 1 }\n';put(p,raw)
        with self.assertRaisesRegex(ValueError,'noncanonical'):
            e.load_bundle(p,sha(raw))

    def test_package_exact_closure(self):
        root=self.root/'package';root.mkdir(mode=0o700);(root/'clients').mkdir(mode=0o700)
        src=Path(__file__).resolve().parent.parent/'package'
        rows=[]
        for n in sorted(e.PACKAGE_FILES):
            raw=(src/n).read_bytes();put(root/n,raw);rows.append(f'{sha(raw)}  {n}\n')
        data=''.join(rows).encode();put(root/'PACKAGE.sha256',data)
        self.assertEqual(set(e.verify_package(root,sha(data))),e.PACKAGE_FILES)
        put(root/'clients/unknown.py',b'unexpected')
        with self.assertRaisesRegex(ValueError,'unexpected client input'):
            e.verify_package(root,sha(data))
        (root/'clients/unknown.py').unlink();put(root/'repeatable_dev_control.py',b'changed')
        with self.assertRaisesRegex(ValueError,'package source drift'):
            e.verify_package(root,sha(data))

    def test_g05_exact_raw_receipt(self):
        adapter=object.__new__(l.LocalAdapter);adapter.prepared=self.p;adapter.paths={'base_python':Path('/trusted/base')};adapter.check_immutable=lambda:None
        evidence={'returncode':0}
        raw=(f'G05_CHECKED_OUT_HEAD={c.HEAD}\nG05_CHECKED_OUT_TREE={c.TREE}\nG05_HEAD_BLOB_AND_EXEC_MODE=PASS count=443\nG05_TRACKED_SHA256_MANIFEST=PASS count=442\nG05_REPOSITORY_ADMISSION=PASS\n').encode()
        calls=[]
        def command(ctrl,label,argv,cwd):
            calls.append((label,argv,cwd));return 0,raw,evidence
        adapter.command=command
        self.assertEqual(adapter.g05(None)['status'],'PASS')
        self.assertEqual(calls[0][1],[Path('/trusted/base'),'-B','-I','-S','tools/g05_ci_admission.py','--expected-head',c.HEAD])
        raw=raw.replace(c.TREE.encode(),b'wrong-tree')
        self.assertEqual(adapter.g05(None)['status'],'FAIL')

    def test_original_first_install_scope_and_receipt(self):
        adapter=object.__new__(l.LocalAdapter);adapter.prepared=self.p;adapter.paths={'service_python':Path('/trusted/service')};adapter.check_immutable=lambda:None
        root=self.root/'run';root.mkdir(mode=0o700);private=root/'private';private.mkdir(mode=0o700)
        control=type('Control',(),{'path':root,'binding':lambda self:{'run_id':'synthetic'}})()
        put(private/'mvp-exec-tools.json',b'{}\n'); adapter.inputs={'tools_sha256':sha(b'{}\n')}
        seen=[]
        def command(ctrl,label,argv,cwd):
            seen.append(argv);(private/'exec-state').mkdir(mode=0o700);put(private/'exec-state/owner.lock',b'')
            return 0,json.dumps({'status':'first_install_provisioned','state':'exec-state','owner_lock':'owner.lock','exec_enabled':False,'native_command_executed':False}).encode(),{'returncode':0}
        adapter.command=command
        self.assertEqual(adapter.first_install(control,private)['status'],'PASS')
        self.assertIn('--confirm-first-install',seen[0]);self.assertIn('--confirm-gateway-stopped',seen[0])
        with self.assertRaisesRegex(ValueError,'not fresh state'):
            adapter.first_install(control,private)
        self.assertEqual(len(seen),1)

    def test_local_git_init_scoped(self):
        adapter=object.__new__(l.LocalAdapter);adapter.prepared=self.p;adapter.paths={'git':Path('/trusted/git')};adapter.check_immutable=lambda:None
        run=self.root/'run';run.mkdir(mode=0o700);root=run/'mixed/workspace';root.mkdir(parents=True,mode=0o700)
        (root/'py-direct').mkdir(mode=0o700);(root/'py-direct/src').mkdir(mode=0o700)
        control=type('Control',(),{'path':run,'binding':lambda self:{'run_id':'synthetic'}})()
        def command(ctrl,label,argv,cwd,env):
            self.assertEqual(argv,[Path('/trusted/git'),'init','--quiet','--template='+str(run/'empty-git-template'),str(root)])
            self.assertEqual(env['GIT_CONFIG_GLOBAL'],'/dev/null')
            (root/'.git').mkdir(mode=0o700);put(root/'.git/config',b'[core]\nrepositoryformatversion = 0\n')
            return 0,b'',{'returncode':0}
        adapter.command=command
        self.assertEqual(adapter.initialize_git(control)['status'],'PASS')
        with self.assertRaisesRegex(ValueError,'existing or enclosing'):
            adapter.initialize_git(control)


if __name__=='__main__':
    unittest.main(verbosity=2)
