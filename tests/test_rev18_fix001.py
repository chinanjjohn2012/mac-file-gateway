"""Rev1.8 FIX-001: exact original controller/client T0; inert synthetic origins and child observations."""
from contextlib import redirect_stdout
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_local as local
import test_repeatable_actual_clients as clients
import test_repeatable_local as old


class FirstInstallOrigins(unittest.TestCase):
    def exercise(self, scenario):
        with tempfile.TemporaryDirectory() as d:
            source=Path(d)/'checkout'; other=Path(d)/'foreign'
            for root,label in ((source,'exact'),(other,'foreign')):
                old.put(root/'gateway/__init__.py',b'# inert package\n')
                old.put(root/'gateway/private_fs.py',('class PrivateFileError(Exception): pass\nLABEL='+repr(label)+'\n').encode())
                old.put(root/'gateway/lbe_mvp_first_setup.py',('from .private_fs import LABEL\ndef initialize_fresh_v2_exec_state(): print('+repr(label)+', LABEL)\n').encode())
                old.put(root/'tools/mvp_exec_first_install.py',b'from gateway.lbe_mvp_first_setup import initialize_fresh_v2_exec_state\nfrom gateway.private_fs import PrivateFileError\ninitialize_fresh_v2_exec_state()\n')
            old.put(other/'tools/__init__.py',b'# inert foreign tools\n')
            with patch.dict(sys.modules),patch.object(sys,'path',[str(source),*sys.path]),patch.object(sys,'argv',['-c',str(source)]),redirect_stdout(io.StringIO()) as output:
                for name in tuple(sys.modules):
                    if name in ('gateway','tools') or name.startswith(('gateway.','tools.')):
                        sys.modules.pop(name)
                if scenario=='foreign-package':
                    sys.path.insert(0,str(other))
                    importlib.import_module('gateway.lbe_mvp_first_setup')
                    sys.path.pop(0)
                elif scenario in ('foreign-setup','foreign-private'):
                    importlib.import_module('gateway')
                    name='gateway.lbe_mvp_first_setup' if scenario=='foreign-setup' else 'gateway.private_fs'
                    spec=importlib.util.spec_from_file_location(name,other/(name.replace('.','/')+'.py'))
                    mod=importlib.util.module_from_spec(spec)
                    sys.modules[name]=mod
                    spec.loader.exec_module(mod)
                elif scenario=='foreign-tools':
                    sys.path.insert(0,str(other))
                    importlib.import_module('tools')
                    sys.path.pop(0)
                elif scenario=='exact-preloaded':
                    importlib.import_module('gateway.lbe_mvp_first_setup')
                if scenario.startswith('foreign'):
                    with self.assertRaisesRegex(SystemExit,'source shadow'):
                        exec(compile(local.FIRST_INSTALL_PROGRAM,'<inert setup program>','exec'),{})
                    self.assertEqual(output.getvalue(),'')
                else:
                    exec(compile(local.FIRST_INSTALL_PROGRAM,'<inert setup program>','exec'),{})
                    self.assertEqual(output.getvalue(),'exact exact\n')

    def test_exact_initializer_and_dependencies(self): self.exercise('exact')
    def test_exact_preloaded_dependencies(self): self.exercise('exact-preloaded')
    def test_foreign_tools_origin(self): self.exercise('foreign-tools')
    def test_foreign_preloaded_gateway_package(self): self.exercise('foreign-package')
    def test_foreign_preloaded_setup(self): self.exercise('foreign-setup')
    def test_foreign_preloaded_private_fs(self): self.exercise('foreign-private')


class ChildRoleEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.actual=clients.ActualClients('test_exact_full_client_flow_and_second_run')
        self.actual.setUp(); self.addCleanup(self.actual.doCleanups)
        self.b=self.actual.b
        self.bind_observations()

    def bind_observations(self):
        # Retain original manual-proof cases as isolated legacy regression.
        # Actual LocalAdapter accepts only O1, never this patched old selector.
        p=patch.object(c,'CHILD_ROLE_PROFILE',c.LEGACY_CHILD_ROLE_PROFILE);p.start();self.addCleanup(p.stop)
        self.inputs=self.b.inputs
        roles=('service_python','service_pytest','pipenv','pipenv_interpreter','pipenv_entry','s3_python','s3_pytest')
        pins={r:{'path':'/synthetic/'+r,'resolved':'/synthetic/'+r,'sha256':'a'*64} for r in roles}
        self.inputs['pins']=pins
        self.inputs['trusted_toolchain']={'kind':'operator-trusted-installed-v2','installations':{
            r:{'version':'3.14.7' if r!='pipenv' else '2026.7.1','provenance':'synthetic test'} for r in ('service_python','pipenv','pipenv_interpreter','s3_python')}}
        h=c.digest(self.inputs); self.b.session['inputs_sha256']=h; self.b.live['inputs_sha256']=h
        self.bad=None; self.mode=None; self.prompts=[]
        p=patch('sys.stdin.isatty',return_value=True);p.start();self.addCleanup(p.stop)
        p=patch('builtins.input',side_effect=self.observe);p.start();self.addCleanup(p.stop)

    def observe(self,prompt):
        name=re.search(r'receipt=([A-Za-z0-9-]+\.json)',prompt)[1]
        self.prompts.append(name)
        roles=('pipenv','pipenv_interpreter','pipenv_entry','s3_python','s3_pytest') if name.endswith('-S3.json') else ('service_python','service_pytest')
        versions={'service_pytest':self.b.runtime[2],'s3_pytest':self.b.runtime[3],'pipenv_entry':'2026.7.1'}
        values={r:{'path':self.inputs['pins'][r]['path'],'resolved':self.inputs['pins'][r]['resolved'],
                   'version':versions[r] if r in versions else self.inputs['trusted_toolchain']['installations'][r]['version']} for r in roles}
        value={'method':'same-child-observed','child_pid':1234,'observed_epoch':int(time.time()),
               'source':'Synthetic same child evidence; no actual process executed.', 'roles':values}
        if name==self.bad:
            if self.mode=='unknown': return 'UNKNOWN'
            if self.mode=='lookup': value['method']='parent-lookup'
            if self.mode=='stale': value['observed_epoch']=0
            if self.mode=='mismatch':
                r='s3_pytest' if name.endswith('-S3.json') else 'service_pytest'
                values[r]['path']=values[r]['resolved']='/synthetic/other/'+r
            if self.mode=='pipenv':values['pipenv_entry']['path']=values['pipenv_entry']['resolved']='/synthetic/other/pipenv'
        return json.dumps(value)

    def execute(self): return self.b.execute()
    def row(self,name): return c.read(self.actual.run_path()/name)['raw']
    def evidence(self,name): return self.row('child-role-'+name)
    def check_blocked(self,name,expected_count=None):
        self.assertEqual(self.execute(),'UNKNOWN')
        raw=self.row(name)
        self.assertEqual(raw['result']['exit_code'],0)
        proof=self.evidence(name)
        self.assertNotEqual(proof['status'],'OPERATOR_OBSERVED_MATCH')
        self.assertEqual(proof['receipt_sha256'],c.digest(c.read(self.actual.run_path()/name)))
        if expected_count is not None:
            self.assertEqual(self.row('client-terminal.json')['observed_success_count'],expected_count)
            self.assertFalse((self.actual.run_path()/'mixed-start.json').exists())
        else:
            self.assertFalse((self.actual.run_path()/'mixed-after-git.json').exists())
        self.assertEqual(c.read(self.actual.run_path()/'terminal.json')['terminal'],'UNKNOWN')

    def test_exact_role_evidence_keeps_original_flow(self):
        self.assertEqual(self.execute(),'COMPLETED')
        self.assertEqual(len(self.prompts),7)
        for name in self.prompts:
            proof=self.evidence(name)
            self.assertEqual(proof['status'],'OPERATOR_OBSERVED_MATCH')
            self.assertEqual(proof['receipt_sha256'],c.digest(c.read(self.actual.run_path()/name)))
        self.assertEqual(self.row('client-terminal.json')['observed_success_count'],18)

    def test_s1_alternate_package_not_counted(self):
        self.bad='REST-S1.json'; self.mode='mismatch';self.check_blocked(self.bad,1)
        self.assertFalse((self.actual.run_path()/'MCP-S1.json').exists())

    def test_s3_same_good_output_wrong_origin_not_counted(self):
        self.bad='Direct-S3.json';self.mode='mismatch';self.check_blocked(self.bad,6)
        self.assertFalse((self.actual.run_path()/'REST-S3.json').exists())

    def test_s3_pipenv_entry_wrong_not_counted(self):
        self.bad='MCP-S3.json';self.mode='pipenv';self.check_blocked(self.bad,8)

    def test_unknown_role_does_not_advance(self):
        self.bad='Direct-S1.json';self.mode='unknown';self.check_blocked(self.bad,0)

    def test_parent_lookup_not_child_observation(self):
        self.bad='Direct-S1.json';self.mode='lookup';self.check_blocked(self.bad,0)

    def test_mixed_wrong_role_no_after_group(self):
        self.bad='mixed-native-s1.json';self.mode='mismatch';self.check_blocked(self.bad)


    def test_stale_observation_not_counted(self):
        self.bad='Direct-S1.json';self.mode='stale';self.check_blocked(self.bad,0)

    def test_missing_role_receipt_prevents_mixed(self):
        original=self.b.before_phase
        def before(control,phase):
            original(control,phase)
            if phase=='MIXED': (control.path/'child-role-Direct-S1.json').unlink()
        self.b.before_phase=before
        with self.assertRaises(FileNotFoundError): self.execute()
        self.assertFalse((self.actual.run_path()/'mixed-start.json').exists())

    def test_copied_role_receipt_prevents_mixed(self):
        original=self.b.before_phase
        def before(control,phase):
            original(control,phase)
            if phase=='MIXED':
                (control.path/'child-role-REST-S1.json').write_bytes((control.path/'child-role-Direct-S1.json').read_bytes())
        self.b.before_phase=before
        with self.assertRaisesRegex(ValueError,'unqualified child role evidence'): self.execute()
        self.assertFalse((self.actual.run_path()/'mixed-start.json').exists())

    def test_mixed_missing_role_receipt_prevents_terminal(self):
        original=self.b.after_phases
        def after(control):
            original(control)
            (control.path/'child-role-mixed-native-s1.json').unlink()
        self.b.after_phases=after
        with self.assertRaises(FileNotFoundError): self.execute()
        self.assertFalse((self.actual.run_path()/'terminal.json').exists())

    def test_mixed_original_overlap_failure_preserves_cleanup(self):
        self.actual.overlap=False
        self.assertEqual(self.execute(),'UNKNOWN')
        self.assertNotIn('mixed-native-s1.json',self.prompts)
        self.assertTrue(self.row('mixed-terminal.json')['service_closed'])
        self.assertFalse((self.actual.run_path()/'mixed-after-git.json').exists())

    def test_ordinary_nonzero_preserves_qualified_predecessor(self):
        self.actual.failure=('REST','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.execute(),'FAILED')
        self.assertEqual(self.prompts,['Direct-S1.json'])
        self.assertEqual(self.row('client-terminal.json')['observed_success_count'],1)
        self.assertFalse((self.actual.run_path()/'child-role-REST-S1.json').exists())


class ChildRoleHistoryTests(unittest.TestCase):
    def test_current_role_evidence_sealed_and_historical_loss_denies_reuse(self):
        from test_repeatable_phase_history import HistoryTests
        h=HistoryTests('test_two_actual_client_flows_with_real_history')
        h.setUp();self.addCleanup(h.doCleanups)
        probe=ChildRoleEvidenceTests('test_exact_role_evidence_keeps_original_flow')
        probe.actual=h.client;probe.b=h.b;probe.bind_observations();self.addCleanup(probe.doCleanups)
        self.assertEqual(h.b.execute(),'COMPLETED')
        root=h.client.run_path()
        proof=c.read(root/'run-proof.json')['raw']
        for name in probe.prompts:
            name='child-role-'+name
            self.assertEqual(proof['files'][name],c.digest(c.read(root/name)))
        h.reconcile()
        (root/'child-role-REST-S3.json').unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):h.reconcile()


class MixedPostObservationTests(unittest.TestCase):
    """Actual MIXED client/controller and local fixture/config verifier; inert product."""
    def setUp(self):
        from test_repeatable_phase_history import HistoryTests
        self.h=HistoryTests('test_two_actual_client_flows_with_real_history')
        self.h.setUp(); self.addCleanup(self.h.doCleanups)
        self.probe=ChildRoleEvidenceTests('test_exact_role_evidence_keeps_original_flow')
        self.probe.actual=self.h.client; self.probe.b=self.h.b
        original=self.probe.observe
        self.during_observation=lambda:None
        def observe(prompt):
            response=original(prompt)
            if self.probe.prompts[-1]=='mixed-native-s1.json':
                self.during_observation()
            return response
        self.probe.observe=observe
        self.probe.bind_observations(); self.addCleanup(self.probe.doCleanups)

    def workspace(self):
        return self.h.client.run_path()/'mixed/workspace'

    def git_calls(self):
        return [call for call in self.h.client.calls if call[0]=='git']

    def assert_stopped_before_after_group(self):
        self.assertEqual(self.h.b.execute(),'UNKNOWN')
        self.assertEqual(self.git_calls(),[('git',0),('git',1)],
                         'after-group Git invoked using stale admission')
        self.assertEqual(self.probe.row('mixed-native-s1.json')['result']['exit_code'],0)
        self.assertEqual(self.probe.prompts.count('mixed-native-s1.json'),1)
        self.assertEqual((self.workspace()/'py-direct/safe.txt').read_bytes(),b'DURING\n')
        self.assertFalse(list(self.h.client.run_path().glob('mixed-after-*.json')))
        self.assertTrue(self.probe.row('mixed-terminal.json')['service_closed'])
        self.assertEqual(c.read(self.h.client.run_path()/'terminal.json')['terminal'],'UNKNOWN')

    def test_config_changed_during_role_prompt_denies_before_next_git(self):
        self.during_observation=lambda:(self.workspace()/'.git/config').write_bytes(b'[core]\n# inert drift\n')
        self.assert_stopped_before_after_group()
        self.assertEqual(self.probe.evidence('mixed-native-s1.json')['status'],'OPERATOR_OBSERVED_MATCH')

    def test_fixture_changed_during_role_prompt_denies_before_next_git(self):
        self.during_observation=lambda:(self.workspace()/'py-direct/test_fixture.py').write_bytes(b'# inert fixture drift\n')
        self.assert_stopped_before_after_group()
        self.assertEqual(self.probe.evidence('mixed-native-s1.json')['status'],'OPERATOR_OBSERVED_MATCH')

    def test_unchanged_input_allows_one_prompt_and_after_group(self):
        self.assertEqual(self.h.b.execute(),'COMPLETED')
        self.assertEqual(self.git_calls(),[('git',0),('git',1),('git',0)])
        self.assertEqual(len(self.probe.prompts),7)
        self.assertEqual(self.probe.prompts.count('mixed-native-s1.json'),1)
        self.assertEqual((self.workspace()/'py-direct/safe.txt').read_bytes(),b'AFTER\n')

    def test_unknown_observation_denies_after_group(self):
        self.probe.bad='mixed-native-s1.json'; self.probe.mode='unknown'
        self.assert_stopped_before_after_group()

    def test_mismatched_observation_denies_after_group(self):
        self.probe.bad='mixed-native-s1.json'; self.probe.mode='mismatch'
        self.assert_stopped_before_after_group()

    def test_budget_lost_during_observation_denies_after_group(self):
        self.during_observation=lambda:setattr(self.h.a.control,'until',time.monotonic()+60)
        self.assert_stopped_before_after_group()
