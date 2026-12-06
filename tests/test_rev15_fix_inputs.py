"""Focused offline regression for the selected-input and first-install findings.
All external launches are trapped; fixture/tool bytes are inert synthetic files.
"""
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_local as l
import repeatable_dev_fixtures as f
import test_repeatable_local as old
import test_repeatable_dev_workflow as flow


class SelectedInputTests(unittest.TestCase):
    def setUp(self):
        self.b = old.LocalTests('test_exact_tool_venv_pins_and_no_relocation')
        self.b.setUp(); self.addCleanup(self.b.doCleanups)
        self.inputs,self.paths,self.home=self.b.pins()
        self.env=patch.dict(os.environ,{'HOME':str(self.home),'PATH':str(self.paths['git'].parent)},clear=True)
        self.env.start();self.addCleanup(self.env.stop)
        original=shutil.which
        self.which=patch.object(l.shutil,'which',side_effect=lambda name,path=None: str(self.paths['git']) if path is not None else original(name))
        self.which.start();self.addCleanup(self.which.stop)

    def verify(self):
        return l.verify_pins(self.inputs,self.b.p)

    def test_service_s3_customization_package_and_bytecode(self):
        for role in ('service_pytest','s3_pytest'):
            site=self.paths[role].parent.parent
            for rel in ('sitecustomize/__init__.py','sitecustomize.pyc','usercustomize/__init__.py','usercustomize.pyc'):
                with self.subTest(role=role,rel=rel):
                    p=old.put(site/rel,b'inert fixture\n')
                    try:
                        with self.assertRaises(ValueError): self.verify()
                    finally:
                        p.unlink()
                        if p.parent!=site:p.parent.rmdir()

    def test_service_s3_bin_cfg_drift(self):
        for role in ('service_python','s3_python'):
            with self.subTest(role=role):
                p=old.put(self.paths[role].parent/'pyvenv.cfg',b'include-system-site-packages = true\n')
                try:
                    with self.assertRaises(ValueError): self.verify()
                finally:p.unlink()

    def test_known_pinned_startup(self):
        site=self.paths['service_pytest'].parent.parent
        p=old.put(site/'sitecustomize.py',b'# reviewed inert customization\n')
        self.inputs['startup'][str(site)][p.name]=old.sha(p.read_bytes())
        self.verify()
        p.write_bytes(b'# changed\n')
        with self.assertRaises(ValueError):self.verify()

    def test_restricted_ambient_selectors(self):
        for name in ('SSH_AUTH_SOCK','WORKON_HOME','HTTPS_PROXY','http_proxy','ALL_PROXY','ACTIONS_ID_TOKEN_REQUEST_URL','ACTIONS_ID_TOKEN_REQUEST_TOKEN'):
            with self.subTest(name=name),patch.dict(os.environ,{name:'synthetic-not-read'}):
                with self.assertRaises(ValueError): l.check_environment(os.environ['PATH'])

    def test_product_git_distinct_unbound_or_missing(self):
        other=old.put(self.b.root/'alternate/git',b'alternate inert tool\n',0o700)
        for replacement in (str(other),None):
            with self.subTest(replacement=replacement),patch.object(l.shutil,'which',side_effect=lambda name,path=None: replacement if path is not None else str(self.paths['git'])):
                with self.assertRaises(ValueError):self.verify()

    def test_product_git_distinct_bound(self):
        other=old.put(self.b.root/'alternate/git',b'qualified inert product tool\n',0o700)
        self.inputs['pins']['product_git']={'path':str(other),'resolved':str(other),'sha256':old.sha(other.read_bytes())}
        self.inputs['git_configs'][str(other.parent.parent/'etc/gitconfig')]=None
        with patch.object(l.shutil,'which',side_effect=lambda name,path=None: str(other) if path is not None else str(self.paths['git'])):
            self.verify()
            other.write_bytes(b'drift')
            with self.assertRaises(ValueError):self.verify()

    def test_go_ancestor_workspace_drift(self):
        for parent in (self.b.p/'workspace/go-project',self.b.p/'workspace',self.b.p):
            with self.subTest(parent=parent):
                p=old.put(parent/'go.work',b'go 1.24\n')
                try:
                    with self.assertRaises(ValueError):self.verify()
                finally:p.unlink()


class FirstInstallTests(unittest.TestCase):
    def setUp(self):
        self.b=flow.WorkflowTests('test_repeat_success_with_fresh_layout_and_preserved_output')
        self.b.setUp();self.addCleanup(self.b.doCleanups)
        self.a=object.__new__(l.LocalAdapter); self.a.prepared=self.b.prepared
        self.a.paths={'service_python':Path('/synthetic/service')};self.a.check_immutable=lambda:None
        self.a.inputs={'tools_sha256':self.b.tools_sha,'expected_venv_sha256':self.b.venv_sha,'runtime':list(self.b.runtime)}
        def command(control,label,argv,cwd):
            p=Path(argv[argv.index('--config-dir')+1]);state=p/'exec-state';state.mkdir(mode=0o700);f.write_new(state/'owner.lock',b'')
            raw=json.dumps({'status':'first_install_provisioned','state':'exec-state','owner_lock':'owner.lock','exec_enabled':False,'native_command_executed':False}).encode()
            return 0,raw,{'returncode':0}
        self.a.command=command

    def test_both_phases_physical_replacements(self):
        with c.new_run(self.b.coord,self.b.session,'r1',{},self.b.session['inputs_sha256'],'f'*64) as r:
            f.fresh_layout(r,self.b.prepared,self.b.venv_sha,self.b.tools_sha)
            for phase,rel in (('SIX','private'),('MIXED','mixed/private')):
                p=r.path/rel
                self.assertEqual(self.a.first_install(r,p)['status'],'PASS')
            git=r.path/'mixed/workspace/.git';git.mkdir(mode=0o700);f.write_new(git/'config',b'[core]\n')
            c.save(r.path/'mixed-git-input.json',{'binding':r.binding(),'raw':{'config_sha256':old.sha(b'[core]\n'),'directories':l.mixed_directory_identities(git.parent)}})
            for phase,rel in (('SIX','private'),('MIXED','mixed/private')):
                p=r.path/rel;self.a.verify_phase_inputs(r,phase)
                for path in (p/'exec-state/owner.lock',p/'exec-state',p):
                    with self.subTest(phase=phase,path=path.name):
                        saved=r.path/'held-original';path.rename(saved)
                        if saved.is_dir():shutil.copytree(saved,path)
                        else:shutil.copy2(saved,path)
                        try:
                            with self.assertRaises(ValueError):self.a.verify_phase_inputs(r,phase)
                        finally:
                            if path.is_dir():shutil.rmtree(path)
                            else:path.unlink()
                            saved.rename(path)


if __name__=='__main__':unittest.main(verbosity=2)
