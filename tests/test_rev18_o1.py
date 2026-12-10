"""O1 actual test clients through inert product/transport seams; no spawn."""
import copy
import json
from pathlib import Path
import threading
import time
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_fixtures as f
import repeatable_dev_observation as o
from test_repeatable_phase_history import HistoryTests


class O1Tests(unittest.TestCase):
    def setUp(self):
        h=HistoryTests('test_two_actual_client_flows_with_real_history')
        h.setUp();self.addCleanup(h.doCleanups);self.h=h;self.b=h.b;self.client=h.client
        self.inputs=self.b.inputs
        roles=('service_python','service_pytest','pipenv','pipenv_interpreter','pipenv_entry','s3_python','s3_pytest','product_git')
        self.inputs['pins']={r:{'path':'/inert/'+r,'resolved':'/inert/'+r,'sha256':'a'*64} for r in roles}
        self.inputs['trusted_toolchain']={'design':o.DESIGN,'kind':o.PROFILE,'installations':{
            r:{'version':'3.14.7','provenance':'synthetic fixture only'} for r in ('service_python','s3_python','pipenv','pipenv_interpreter')}}
        for project in ('py-direct','py-pipenv'):
            raw=(Path(__file__).resolve().parent.parent/'overlays'/project/'conftest.py').read_bytes()
            f.write_new(self.b.prepared/'workspace'/project/'conftest.py',raw)
        digest=c.digest(self.inputs);self.b.session['inputs_sha256']=digest;self.b.live['inputs_sha256']=digest
        self.bad=None;self.mode=None;self.last_child=None
        self.client.o1_launch=self.launch
        self.client.o1_result=self.result
        self.client.o1_git=self.git

    def name(self,service,case):
        return 'mixed-native-s1.json' if service.mixed else self.client.route+'-'+case[0]+'.json'

    def launch(self,service,case):
        if case[0] not in ('S1','S3'):return
        name=self.name(service,case);control=self.h.a.control
        obs=control.o1_observer
        expected,_,_=o.expected_launch(self.inputs,name,control.path)
        if name==self.bad and self.mode=='missing':return
        exe,argv,cwd=expected['executable'],expected['argv'],expected['cwd']
        if name==self.bad and self.mode=='wrong-cwd':cwd='/wrong'
        if name==self.bad and self.mode=='wrong-argv':argv=argv+['unexpected']
        def emit():obs.audit('subprocess.Popen',(exe,argv,cwd,{'DO_NOT_RETAIN':'synthetic'}))
        if self.client.route in ('REST','MCP') and not service.mixed:
            t=threading.Thread(target=emit);t.start();t.join()
        else:emit()
        if name==self.bad and self.mode=='duplicate':emit()

    def result(self,service,case,result):
        if case[0] not in ('S1','S3') or result.get('exit_code')!=0:return
        name=self.name(service,case);s3=case[0]=='S3'
        pins=self.inputs['pins'];py='s3_python' if s3 else 'service_python';pt='s3_pytest' if s3 else 'service_pytest'
        child=dict(pid=1234,observed_ns=time.time_ns(),executable=pins[py]['path'],resolved=pins[py]['resolved'],
                   prefix=str(Path(pins[py]['path']).parent.parent),base_prefix='/inert/base',version='3.14.7 synthetic',
                   cache_tag=self.b.runtime[1 if s3 else 0],pytest_path=pins[pt]['path'],pytest_resolved=pins[pt]['resolved'],
                   pytest_version=self.b.runtime[3 if s3 else 2])
        if name==self.bad:
            if self.mode=='no-record':return
            if self.mode=='wrong-role':child['pytest_resolved']='/wrong'
            if self.mode=='stale':child['observed_ns']=0
            if self.mode=='replay':child=copy.deepcopy(self.last_child)
            if self.mode=='redacted':child['pytest_path']='<redacted>'
        encoded=o.PREFIX+json.dumps(child,sort_keys=True,ensure_ascii=True,separators=(',',':'))
        self.last_child=child
        if name==self.bad and self.mode=='two-records':encoded+='\n'+encoded
        if name==self.bad and self.mode=='malformed':encoded=o.PREFIX+'{malformed'
        result['stdout']=encoded+'\n'+result['stdout']
        if name==self.bad:
            if self.mode=='truncated':result['stdout_truncated']=True;result['stdout']=result['stdout'][:200]
            if self.mode=='skipped':result['stdout']=encoded+'\n2 passed, 1 skipped in 0.1s'
            if self.mode=='contradictory':result['stderr']='1 failed in 0.1s'

    def git(self,service):
        control=self.h.a.control
        if not hasattr(control,'o1_observer'):return
        git=self.inputs['pins']['product_git']['resolved']
        control.o1_observer.audit('subprocess.Popen',(git,[git,'status'],str(service.root),None))
        if self.bad=='mixed-native-s1.json' and self.mode=='during-extra' and service.active:
            control.o1_observer.audit('subprocess.Popen',('/wrong',['/wrong'],str(service.root/'py-direct'),None))

    def proof(self,name):
        return c.read(self.client.run_path()/('child-role-'+name))['raw']

    def assert_unknown(self,name,count=None):
        self.assertEqual(self.b.execute(),'UNKNOWN')
        path=self.client.run_path()
        if count is not None:
            self.assertEqual(c.read(path/'client-terminal.json')['raw']['observed_success_count'],count)
            self.assertFalse((path/'mixed-start.json').exists())
        else:
            self.assertFalse((path/'mixed-after-git.json').exists())
        self.assertEqual(c.read(path/'terminal.json')['terminal'],'UNKNOWN')

    def test_complete_and_sealed_history(self):
        self.assertEqual(self.b.execute(),'COMPLETED')
        names=[f'{route}-{case}.json' for route in ('Direct','REST','MCP') for case in ('S1','S3')]+['mixed-native-s1.json']
        for name in names:
            p=self.proof(name)
            self.assertEqual(p['status'],'AUTOMATIC_OBSERVED_MATCH')
            self.assertEqual(p['receipt_sha256'],c.digest(c.read(self.client.run_path()/name)))
            self.assertEqual(p['observation']['pipenv_evidence'],list(o.GRADES) if '-S3' in name else [])
            self.assertNotIn('DO_NOT_RETAIN',json.dumps(p))
        self.h.reconcile()
        (self.client.run_path()/'child-role-REST-S3.json').unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):self.h.reconcile()

    def test_missing_event(self):
        self.bad='Direct-S1.json';self.mode='missing';self.assert_unknown(self.bad,0)

    def test_duplicate_event(self):
        self.bad='REST-S1.json';self.mode='duplicate';self.assert_unknown(self.bad,1)

    def test_wrong_cwd(self):
        self.bad='MCP-S1.json';self.mode='wrong-cwd';self.assert_unknown(self.bad,2)

    def test_wrong_s3_role(self):
        self.bad='Direct-S3.json';self.mode='wrong-role';self.assert_unknown(self.bad,6)

    def test_missing_record(self):
        self.bad='Direct-S1.json';self.mode='no-record';self.assert_unknown(self.bad,0)

    def test_duplicate_record(self):
        self.bad='Direct-S1.json';self.mode='two-records';self.assert_unknown(self.bad,0)

    def test_stale_record(self):
        self.bad='Direct-S1.json';self.mode='stale';self.assert_unknown(self.bad,0)

    def test_replayed_prior_record(self):
        self.bad='REST-S1.json';self.mode='replay';self.assert_unknown(self.bad,1)

    def test_redacted_record(self):
        self.bad='Direct-S1.json';self.mode='redacted';self.assert_unknown(self.bad,0)

    def test_mixed_missing_launch_stops_before_during(self):
        self.bad='mixed-native-s1.json';self.mode='missing';self.assert_unknown(self.bad)
        self.assertEqual([x for x in self.client.calls if x[0]=='git'],[('git',0)])

    def test_mixed_later_during_effect_refuses_extra_launch(self):
        self.bad='mixed-native-s1.json';self.mode='during-extra';self.assert_unknown(self.bad)
        self.assertFalse((self.client.run_path()/'mixed-during-read-before.json').exists())

    def test_mixed_final_proof_stops_after_group(self):
        self.bad='mixed-native-s1.json';self.mode='wrong-role';self.assert_unknown(self.bad)
        self.assertEqual([x for x in self.client.calls if x[0]=='git'],[('git',0),('git',1)])

    def test_mixed_drift_after_qualification_stops_after_group(self):
        original=o.qualify
        def qualify(*args):
            value=original(*args)
            if args[2]=='mixed-native-s1.json':
                (self.client.run_path()/'mixed/workspace/.git/config').write_bytes(b'[core]\n# drift\n')
            return value
        with patch.object(o,'qualify',side_effect=qualify):
            self.assert_unknown('mixed-native-s1.json')
        self.assertEqual([x for x in self.client.calls if x[0]=='git'],[('git',0),('git',1)])

    def test_wrong_argv(self):
        self.bad='Direct-S1.json';self.mode='wrong-argv';self.assert_unknown(self.bad,0)

    def test_malformed_record(self):
        self.bad='Direct-S1.json';self.mode='malformed';self.assert_unknown(self.bad,0)
        self.assertTrue((self.client.run_path()/self.bad).is_file())

    def test_truncated_output(self):
        self.bad='Direct-S1.json';self.mode='truncated';self.assert_unknown(self.bad,0)
        self.assertTrue(c.read(self.client.run_path()/self.bad)['raw']['result']['stdout_truncated'])

    def test_skipped_summary(self):
        self.bad='Direct-S1.json';self.mode='skipped';self.assert_unknown(self.bad,0)

    def test_contradictory_summary(self):
        self.bad='Direct-S1.json';self.mode='contradictory';self.assert_unknown(self.bad,0)

    def test_nonzero_keeps_original_failure(self):
        self.client.failure=('Direct','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED')
        self.assertEqual(c.read(self.client.run_path()/'Direct-S1.json')['raw']['result']['exit_code'],1)
        self.assert_failed_launch_proof('Direct-S1.json')
        self.h.reconcile()
        self.assertFalse((self.client.run_path()/'mixed-start.json').exists())

    def test_finish_failure_preserves_original_receipt(self):
        original=o.LaunchObserver.finish
        def finish(observer,name):
            with patch.object(o.time,'time_ns',side_effect=OSError('inert clock failure')):
                original(observer,name)
        with patch.object(o.LaunchObserver,'finish',finish):
            self.assert_unknown('Direct-S1.json',0)
        self.assertEqual(c.read(self.client.run_path()/'Direct-S1.json')['raw']['result']['exit_code'],0)
        self.assertEqual(self.proof('Direct-S1.json')['status'],'UNKNOWN')


    def assert_failed_launch_proof(self, name):
        row = c.read(self.client.run_path()/name)
        self.assertEqual(row['raw']['result']['exit_code'],1)
        proof = self.proof(name)
        self.assertEqual(proof['status'],'AUTOMATIC_LAUNCH_MATCH_NONZERO')
        self.assertEqual(proof['receipt_sha256'],c.digest(row))
        self.assertEqual(proof['receipt'],name)
        self.assertIsNone(proof['observation']['child'])
        self.assertIsNotNone(proof['observation']['window']['event'])
        self.assertFalse(proof['observation']['window']['invalid'])

    def assert_failed_six(self, route, case, mode=None):
        name = route+'-'+case+'.json'
        self.client.failure=(route,case,{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.bad=name;self.mode=mode
        if mode is not None:
            count=(0 if case=='S1' else 6)+('Direct','REST','MCP').index(route)
            self.assert_unknown(name,count)
            self.assertEqual(c.read(self.client.run_path()/name)['raw']['result']['exit_code'],1)
            self.assertFalse((self.client.run_path()/'post-effects.json').exists())
            with self.assertRaises(ValueError):self.h.reconcile()
        else:
            self.assertEqual(self.b.execute(),'FAILED')
            self.assert_failed_launch_proof(name)
            self.h.reconcile()

    def test_failed_rest_s1_qualified(self):
        self.assert_failed_six('REST','S1')

    def test_failed_mcp_s3_qualified(self):
        self.assert_failed_six('MCP','S3')

    def test_failed_direct_s3_qualified(self):
        self.assert_failed_six('Direct','S3')

    def test_failed_direct_missing_event_unknown(self):
        self.assert_failed_six('Direct','S1','missing')

    def test_failed_rest_duplicate_event_unknown(self):
        self.assert_failed_six('REST','S1','duplicate')

    def test_failed_mcp_s3_wrong_event_unknown(self):
        self.assert_failed_six('MCP','S3','wrong-cwd')

    def test_failed_rest_s3_finish_error_unknown(self):
        original=o.LaunchObserver.finish
        def finish(observer,name):
            if name=='REST-S3.json':
                with patch.object(o.time,'time_ns',side_effect=OSError('inert finish failure')):
                    original(observer,name)
            else:
                original(observer,name)
        self.client.failure=('REST','S3',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        with patch.object(o.LaunchObserver,'finish',finish):
            self.assert_unknown('REST-S3.json',7)
        self.assertEqual(c.read(self.client.run_path()/'REST-S3.json')['raw']['result']['exit_code'],1)
        self.assertFalse((self.client.run_path()/'post-effects.json').exists())

    def test_failed_mixed_early_qualified(self):
        self.client.early_mixed_failure=True
        self.assertEqual(self.b.execute(),'FAILED')
        self.assert_failed_launch_proof('mixed-native-s1.json')
        self.h.reconcile()
        self.assertFalse((self.client.run_path()/'mixed-during-git.json').exists())

    def test_failed_mixed_late_qualified(self):
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED')
        self.assert_failed_launch_proof('mixed-native-s1.json')
        self.h.reconcile()
        self.assertFalse((self.client.run_path()/'mixed-after-git.json').exists())

    def test_failed_mixed_early_missing_event_unknown(self):
        self.client.early_mixed_failure=True
        self.bad='mixed-native-s1.json';self.mode='missing'
        self.assert_unknown(self.bad)
        self.assertEqual(c.read(self.client.run_path()/self.bad)['raw']['result']['exit_code'],1)
        self.assertFalse((self.client.run_path()/'post-effects.json').exists())
        self.assertTrue(self.client.services[-1].closed)
        with self.assertRaises(ValueError):self.h.reconcile()

    def test_failed_mixed_late_finish_error_unknown(self):
        original=o.LaunchObserver.finish
        def finish(observer,name):
            if name=='mixed-native-s1.json':
                with patch.object(o.time,'time_ns',side_effect=OSError('inert finish failure')):
                    original(observer,name)
            else:
                original(observer,name)
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        with patch.object(o.LaunchObserver,'finish',finish):
            self.assert_unknown('mixed-native-s1.json')
        self.assertEqual(c.read(self.client.run_path()/'mixed-native-s1.json')['raw']['result']['exit_code'],1)
        self.assertTrue(self.client.services[-1].closed)
        self.assertFalse((self.client.run_path()/'post-effects.json').exists())

    def test_failed_launch_history_loss_blocks_reuse(self):
        self.assert_failed_six('MCP','S1')
        path=self.client.run_path()/'child-role-MCP-S1.json'
        path.unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):self.h.reconcile()

    def test_failed_launch_history_binding_drift_blocks_reuse(self):
        self.assert_failed_six('REST','S3')
        path=self.client.run_path()/'child-role-REST-S3.json'
        row=c.read(path)
        row['raw']['observation']['window']['event']['cwd']='/inert/wrong'
        path.write_bytes(c.canonical_bytes(row))
        with self.assertRaises(ValueError):self.h.reconcile()

    def test_actual_overlay_cache_selection_denied(self):
        # Only compile an inert differing constant, read the code object without
        # executing it, then check actual workspace admission. No foreign code.
        import sys
        from importlib import machinery, util, _bootstrap_external
        self.assertTrue(sys.dont_write_bytecode)
        runtime=(sys.implementation.cache_tag,sys.implementation.cache_tag,*self.b.runtime[2:])
        for project in ('py-direct','py-pipenv'):
            with self.subTest(project=project):
                source=self.b.prepared/'workspace'/project/'conftest.py'
                cache=Path(util.cache_from_source(str(source)))
                cache.parent.mkdir(mode=0o700,exist_ok=True)
                st=source.stat()
                code=compile("marker = 'synthetic differing overlay'\n",str(source),'exec')
                raw=bytes(_bootstrap_external._code_to_timestamp_pyc(code,int(st.st_mtime),st.st_size))
                f.write_new(cache,raw)
                try:
                    loader=machinery.SourceFileLoader('inert_overlay',str(source))
                    self.assertIn('synthetic differing overlay',loader.get_code('inert_overlay').co_consts)
                    with self.assertRaises(ValueError):
                        f.inspect_workspace(self.b.prepared/'workspace',self.b.venv_sha,runtime,o1=True)
                finally:
                    cache.unlink()

    def inject_cache(self, root, project, pytest_cache):
        i=0 if project=='py-direct' else 1
        tag=self.b.runtime[i];version=self.b.runtime[2+i]
        leaf=f'conftest.{tag}-pytest-{version}.pyc' if pytest_cache else f'conftest.{tag}.pyc'
        path=root/project/'__pycache__'/leaf
        path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
        f.write_new(path,b'inert unbound executable cache bytes')
        return path

    def assert_cache_stops_six(self, route, case, project, pytest_cache, count):
        def admit(actual_route,actual_case):
            self.client.admit(actual_route,actual_case)
            if (actual_route,actual_case[0])==(route,case):
                self.inject_cache(self.b.prepared/'workspace',project,pytest_cache)
        from clients import observe_dev003_six_rev15 as six_client
        with patch.object(six_client,'operator_admission',side_effect=admit):
            self.assert_unknown(route+'-'+case+'.json',count)
        self.assertNotIn(('exec',route,case),self.client.calls)

    def test_direct_overlay_cache_between_requests_denied(self):
        self.assert_cache_stops_six('REST','S1','py-direct',True,1)

    def test_pipenv_overlay_cache_between_requests_denied(self):
        self.assert_cache_stops_six('REST','S3','py-pipenv',False,7)

    def test_mixed_overlay_cache_before_after_denied(self):
        def admit(route,case):
            self.client.admit(route,case)
            if route=='MIXED-after':
                self.inject_cache(self.client.run_path()/'mixed/workspace','py-direct',True)
        with patch.dict(self.b.six,{'operator_admission':admit}):
            self.assert_unknown('mixed-native-s1.json')
        self.assertEqual([x for x in self.client.calls if x[0]=='git'],[('git',0),('git',1)])

    def test_old_archived_overlay_cache_read_only_identity(self):
        # Preserve verification of already archived bytes, never live admission.
        import repeatable_dev_local as l
        archive=self.b.root/'historical-run'/'prior-generated'
        archive.mkdir(parents=True,mode=0o700)
        path=self.inject_cache(archive,'py-direct',True)
        _,identity,_=f.file_identity(path,2*1024**2)
        name=str(path.relative_to(archive))
        pre={'inputs':self.inputs,'prior_outputs':{name:identity}}
        self.assertEqual(l.archived_outputs(archive.parent,pre)[name]['bytes'],identity)
        self.assertTrue(path.is_file())


    def test_failed_mixed_late_duplicate_event_unknown(self):
        original=self.client.o1_result
        def result(service,case,raw):
            original(service,case,raw)
            if service.mixed:
                control=self.h.a.control
                event,_,_=o.expected_launch(self.inputs,'mixed-native-s1.json',control.path)
                control.o1_observer.audit('subprocess.Popen',
                    (event['executable'],event['argv'],event['cwd'],None))
        self.client.o1_result=result
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assert_unknown('mixed-native-s1.json')
        self.assertEqual(c.read(self.client.run_path()/'mixed-native-s1.json')['raw']['result']['exit_code'],1)
        self.assertTrue(self.client.services[-1].closed)
        self.assertFalse((self.client.run_path()/'post-effects.json').exists())

    def test_nonzero_with_success_only_record_unknown(self):
        self.client.failure=('Direct','S1',{'exit_code':1,'stdout':o.PREFIX+'{}\n1 failed in 0.1s'})
        self.assert_unknown('Direct-S1.json',0)
        self.assertEqual(c.read(self.client.run_path()/'Direct-S1.json')['raw']['result']['exit_code'],1)
        self.assertFalse((self.client.run_path()/'post-effects.json').exists())

    def test_product_shaped_backups_complete_and_seal(self):
        self.assertEqual(self.b.execute(), 'COMPLETED')
        path = self.client.run_path()
        root = path/'mixed/workspace'
        for phase, old in (('before', b'INITIAL\n'), ('during', b'BEFORE\n'), ('after', b'DURING\n')):
            result = c.read(path/('mixed-'+phase+'-write.json'))['raw']
            self.assertEqual((root/result['backup_path']).read_bytes(), old)
        self.assertEqual(len(list((root/'.gateway-backups').iterdir())), 7)
        self.h.reconcile()

    def backup_refused(self, mutate):
        self.client.backup_effect = mutate
        self.assertEqual(self.b.execute(), 'UNKNOWN')
        path = self.client.run_path()
        self.assertTrue((path/'mixed-before-write.json').is_file())
        self.assertFalse((path/'mixed-before-read-after.json').exists())
        self.assertNotIn(('exec','MIXED','S1'), self.client.calls)
        self.assertEqual(c.read(path/'terminal.json')['terminal'], 'UNKNOWN')
        with self.assertRaisesRegex(ValueError, 'unknown historical run'):
            self.h.reconcile()

    def test_backup_extra_file_refused(self):
        self.backup_refused(lambda service, result, payload, meta:
                            f.write_new(payload.parent/'unexpected.py', b'inert'))

    def test_backup_wrong_payload_refused(self):
        self.backup_refused(lambda service, result, payload, meta:
                            payload.write_bytes(b'WRONG!!\n'))

    def test_backup_missing_metadata_refused(self):
        self.backup_refused(lambda service, result, payload, meta: meta.unlink())

    def test_backup_symlink_refused(self):
        def mutate(service, result, payload, meta):
            held = service.root.parent/'held-synthetic-backup'
            payload.rename(held)
            payload.symlink_to(held)
        self.backup_refused(mutate)

    def test_backup_wrong_receipt_path_refused(self):
        def mutate(service, result, payload, meta):
            result['backup_path'] = '.gateway-backups/../py-direct/safe.txt'
        self.backup_refused(mutate)

    def test_backup_sealed_history_tamper_refused(self):
        self.assertEqual(self.b.execute(), 'COMPLETED')
        self.h.reconcile()
        path = self.client.run_path()
        result = c.read(path/'mixed-before-write.json')['raw']
        (path/'mixed/workspace'/result['backup_path']).write_bytes(b'changed\n')
        with self.assertRaises(ValueError):
            self.h.reconcile()

