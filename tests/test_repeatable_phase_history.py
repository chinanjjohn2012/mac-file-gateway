"""T0: exact phase dispatch and history, fake foreign execution only."""
import os
from pathlib import Path
import sys
import time
import types
import unittest
from unittest.mock import patch

import repeatable_dev_control as c
import repeatable_dev_entry as e
import repeatable_dev_local as l
import repeatable_dev_fixtures as f
import test_repeatable_actual_clients as real
import test_repeatable_dev_workflow as old


class PhaseTests(unittest.TestCase):
    def setUp(self):
        self.b=old.WorkflowTests('test_repeat_success_with_fresh_layout_and_preserved_output')
        self.b.setUp();self.addCleanup(self.b.doCleanups)
        self.root=self.b.prepared; (self.root/'source').mkdir(mode=0o700)
        self.adapter=types.SimpleNamespace(coordinator=self.b.coord,prepared=self.root,session=self.b.session,
            inputs=self.b.inputs,paths={'service_python':Path('/synthetic/venv/bin/python')},check_immutable=lambda:None,verify_phase_inputs=lambda *a:None)
        self.calls=[]
        observed={'executable':'/synthetic/venv/bin/python','prefix':'/synthetic/venv',
                  'python_version':'synthetic','cache_tag':'synthetic','pytest_version':'synthetic',
                  'entries':{name:'/synthetic/'+name for name in e.SERVICE_ENTRIES}}
        for name,value in [('expected_service_runtime',observed),
                           ('observe_service_runtime',dict(observed,loaded=[]))]:
            p=patch.object(e,name,return_value=value);p.start();self.addCleanup(p.stop)

    def new_run(self):
        return c.new_run(self.b.coord,self.b.session,'r1',{},self.b.session['inputs_sha256'],'f'*64)

    def child(self,control,phase='SIX'):
        args=types.SimpleNamespace(lock_fd=control.lock_fd,run_id='r1',phase=phase,package_sha256='a'*64)
        def run(child,prepared):
            self.assertEqual(child.phase,phase)
            self.assertEqual(child.phase_begin,control.phase_begin)
            self.assertEqual(child.until,control.until)
            self.assertEqual(child.binding(),control.binding())
            with self.assertRaises(BlockingIOError):
                with c.coordinator_lock(self.b.coord):
                    pass
            self.calls.append('worker')
        fake_six=types.SimpleNamespace(run=run)
        with patch.object(e,'verify_package',return_value={}),patch('os.getppid',return_value=os.getpid()),patch.object(sys,'executable','/synthetic/venv/bin/python'),patch.object(sys,'prefix','/synthetic/venv'),patch.object(sys,'base_prefix','/synthetic/base'):
            e.worker(c,self.adapter,self.root,args,fake_six,None)

    def test_same_lock_and_budget_exact_dispatch(self):
        with self.new_run() as r:
            r.advance('SIX',{'binding':r.binding(),'setup_sha256':'d'*64})
            def fake_run(argv,**kw):
                self.assertEqual(kw['pass_fds'],(r.lock_fd,));self.assertEqual(kw['cwd'],self.root/'source')
                self.assertEqual(argv[:4],['/synthetic/venv/bin/python','-B','-I',str(self.root/'repeatable_dev_entry.py')])
                self.child(r)
                return types.SimpleNamespace(returncode=0)
            with patch.object(e,'verify_package',return_value={}),patch('subprocess.run',side_effect=fake_run):
                e.dispatch(r,self.adapter,self.root,'a'*64,self.root/'bundle.json','b'*64,'SIX')
                self.assertEqual(self.calls,['worker'])
                self.assertEqual(c.read(r.path/'six-process.json')['raw']['returncode'],0)
                with self.assertRaises(FileExistsError):
                    e.dispatch(r,self.adapter,self.root,'a'*64,self.root/'bundle.json','b'*64,'SIX')
                with self.assertRaises(FileExistsError):
                    self.child(r)

    def test_phase_process_without_worker_evidence_refuses(self):
        with self.new_run() as r:
            r.advance('SIX',{'binding':r.binding(),'setup_sha256':'d'*64})
            with patch.object(e,'verify_package',return_value={}),patch('subprocess.run',return_value=types.SimpleNamespace(returncode=0)),self.assertRaises(OSError):
                e.dispatch(r,self.adapter,self.root,'a'*64,self.root/'bundle.json','b'*64,'SIX')
            self.assertFalse((r.path/'terminal.json').exists())

    def test_phase_specific_fresh_inputs(self):
        adapter=object.__new__(l.LocalAdapter);adapter.prepared=self.root
        adapter.inputs={'tools_sha256':self.b.tools_sha,'expected_venv_sha256':self.b.venv_sha,'runtime':list(self.b.runtime)}
        with self.new_run() as r:
            f.fresh_layout(r,self.root,self.b.venv_sha,self.b.tools_sha)
            for rel in ('private','mixed/private'):
                state=r.path/rel/'exec-state';state.mkdir(mode=0o700);f.write_new(state/'owner.lock',b'')
                phase='SIX' if rel=='private' else 'MIXED'
                c.save(r.path/('first-install-'+rel.replace('/','-')+'-identity.json'),{'binding':r.binding(),'raw':{'phase':phase,'identity':adapter.private_identity(r.path/rel,fresh=True)}})
            adapter.verify_phase_inputs(r,'SIX')
            git=r.path/'mixed/workspace/.git';git.mkdir(mode=0o700)
            f.write_new(git/'config',b'[core]\n')
            import hashlib
            c.save(r.path/'mixed-git-input.json',{'binding':r.binding(),'raw':{'config_sha256':hashlib.sha256(b'[core]\n').hexdigest(),'directories':l.mixed_directory_identities(git.parent)}})
            adapter.verify_phase_inputs(r,'MIXED')
            (r.path/'mixed/workspace/py-direct/safe.txt').write_bytes(b'AFTER\n')
            with self.assertRaisesRegex(ValueError,'MIXED fixture drift'):
                adapter.verify_phase_inputs(r,'MIXED')
            f.write_new(r.path/'private/exec-state/stale.json',b'{}')
            with self.assertRaisesRegex(ValueError,'phase state not fresh'):
                adapter.verify_phase_inputs(r,'SIX')

    def test_phase_nonzero_preserves_unresolved(self):
        with self.new_run() as r:
            r.advance('SIX',{'binding':r.binding(),'setup_sha256':'d'*64})
            with patch.object(e,'verify_package',return_value={}),patch('subprocess.run',return_value=types.SimpleNamespace(returncode=1)),self.assertRaisesRegex(ValueError,'phase process failed'):
                e.dispatch(r,self.adapter,self.root,'a'*64,self.root/'bundle.json','b'*64,'SIX')
            self.assertEqual(c.read(r.path/'six-process.json')['raw']['returncode'],1)
            self.assertFalse((r.path/'terminal.json').exists())

    def test_worker_wrong_parent_no_execution(self):
        with self.new_run() as r:
            r.advance('SIX',{'binding':r.binding(),'setup_sha256':'d'*64})
            def fake_run(*args,**kw):
                record=c.read(r.path/'six-dispatch.json');record['parent_pid']=-1
                (r.path/'six-dispatch.json').write_bytes(c.canonical_bytes(record))
                self.child(r)
                raise AssertionError('must not reach here')
            with patch.object(e,'verify_package',return_value={}),patch('subprocess.run',side_effect=fake_run),self.assertRaisesRegex(ValueError,'dispatch mismatch'):
                e.dispatch(r,self.adapter,self.root,'a'*64,self.root/'bundle.json','b'*64,'SIX')
            self.assertEqual(self.calls,[])


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.client=real.ActualClients('test_exact_full_client_flow_and_second_run')
        self.client.setUp();self.addCleanup(self.client.doCleanups)
        self.b=self.client.b
        # Exercise the actual adapter's setup/physical proof functions and the
        # actual client bodies, with explicit inert setup/dispatch substitutes.
        # No subprocess, product import or network is permitted by the T0 traps.
        self.a=object.__new__(l.LocalAdapter)
        self.a.prepared=self.b.prepared;self.a.coordinator=self.b.coord
        self.a.inputs=self.b.inputs;self.a.session=self.b.session
        self.a.bundle={'legacy':{'initial_outputs':{}}}
        self.a.check_immutable=lambda:None
        self.a.paths={k:Path('/synthetic/'+k) for k in ('base_python','service_python','git')}
        self.a.note='Synthetic T0 facts: no actual native or foreign execution.'
        self.b.bind_run=self.a.bind_run
        p=patch.object(l,'note',return_value=self.a.note);p.start();self.addCleanup(p.stop)
        def command(control,label,argv,cwd,env=None):
            if label=='g05':
                raw=('\n'.join([f'G05_CHECKED_OUT_HEAD={c.HEAD}',f'G05_CHECKED_OUT_TREE={c.TREE}',
                    'G05_HEAD_BLOB_AND_EXEC_MODE=PASS count=443','G05_TRACKED_SHA256_MANIFEST=PASS count=442','G05_REPOSITORY_ADMISSION=PASS'])+'\n').encode()
            elif label=='git-init':
                git=Path(cwd)/'.git';git.mkdir(mode=0o700);f.write_new(git/'config',b'[core]\n');raw=b''
            elif label.startswith('first-install-'):
                path=Path(argv[argv.index('--config-dir')+1]);state=path/'exec-state';state.mkdir(mode=0o700);f.write_new(state/'owner.lock',b'')
                raw=c.canonical_bytes({'status':'first_install_provisioned','state':'exec-state','owner_lock':'owner.lock','exec_enabled':False,'native_command_executed':False})
            else:raise AssertionError('unexpected synthetic command')
            f.write_new(control.path/(label+'.stdout'),raw);f.write_new(control.path/(label+'.stderr'),b'')
            evidence={'returncode':0,'stdout_sha256':l.hash_file(control.path/(label+'.stdout')),'stderr_sha256':l.hash_file(control.path/(label+'.stderr')),'argv':list(map(str,argv)),'cwd':str(cwd)}
            c.save(control.path/(label+'.command.json'),{'binding':control.binding(),'raw':evidence})
            return 0,raw,evidence
        self.a.command=command
        self.b.g05=self.a.g05;self.b.initialize_git=self.a.initialize_git;self.b.first_install=self.a.first_install
        self.b.before_phase=self.a.before_phase
        self.b.six=dict(self.b.six);self.b.mixed=dict(self.b.mixed)
        def wrap(original,phase):
            def run(control,prepared,**kwargs):
                tag=phase.lower()
                c.save(control.path/(tag+'-dispatch.json'),{'binding':control.binding(),'phase':phase,'entry_sha256':c.digest(c.read(control.path/(tag+'-entry.json'))), 'synthetic_t0':True})
                c.save(control.path/(tag+'-worker-start.json'),{'binding':control.binding(),'raw':{'phase':phase,'pid':os.getpid()}})
                control.admission_check=lambda fresh=False,mixed_stage=None:self.a.verify_active_inputs(control,phase,fresh=fresh,mixed_stage=mixed_stage)
                original(control,prepared,**kwargs)
                c.save(control.path/(tag+'-process.json'),{'binding':control.binding(),'raw':{'returncode':0}})
            return run
        self.b.six['run']=wrap(self.b.six['run'],'SIX');self.b.mixed['run']=wrap(self.b.mixed['run'],'MIXED')
        self.b.after_phases=self.a.after_phases;self.b.after_failure=self.a.after_failure

    def reconcile(self):
        self.b.live['reconciled'],self.b.live['prior_outputs']=l.history(self.b.coord,{})

    def test_two_actual_client_flows_with_real_history(self):
        self.assertEqual(self.b.execute(),'COMPLETED');self.reconcile()
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()
        self.assertEqual(set(self.b.live['reconciled']),{'r1','r2'})
        self.assertEqual(set(self.b.live['prior_outputs']),{'go-project/bin/app'})
        end=c.read(self.client.run_path('r2')/'terminal.json');self.assertIn('effects_sha256',end)

    def test_mixed_known_generated_outputs_after_child_are_allowed(self):
        def admit(route,case):
            self.client.admit(route,case)
            if route=='MIXED-after':
                root=self.client.run_path()/'mixed/workspace/py-direct'
                tag,_,version,_=self.a.inputs['runtime']
                for rel in ('.pytest_cache/v/cache/nodeids',
                            f'__pycache__/test_native_overlap.{tag}-pytest-{version}.pyc'):
                    path=root/rel
                    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                    f.write_new(path,b'inert synthetic output')
        with patch.dict(self.b.six,{'operator_admission':admit}):
            self.assertEqual(self.b.execute(),'COMPLETED')
        self.reconcile()

    def test_mixed_unexpected_pre_native_output_stops(self):
        def admit(route,case):
            self.client.admit(route,case)
            if route=='MIXED-native':
                root=self.client.run_path()/'mixed/workspace/py-direct'
                (root/'.pytest_cache').mkdir(mode=0o700)
                f.write_new(root/'.pytest_cache/README.md',b'premature output')
        with patch.dict(self.b.six,{'operator_admission':admit}):
            self.assertEqual(self.b.execute(),'UNKNOWN')
        self.assertNotIn(('exec','MIXED','S1'),self.client.calls)

    def test_ordinary_failure_history_repeat(self):
        self.client.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED');self.reconcile()
        self.client.failure=None
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()

    def test_historical_receipt_loss_blocks(self):
        self.assertEqual(self.b.execute(),'COMPLETED')
        (self.client.run_path()/'MCP-S3.json').unlink()
        with self.assertRaisesRegex(ValueError,"SIX receipt set drift"):self.reconcile()

    def test_post_effects_tampering_blocks(self):
        self.assertEqual(self.b.execute(),'COMPLETED')
        p=self.client.run_path()/'post-effects.json';record=c.read(p);record['raw']['outputs']={};p.write_bytes(c.canonical_bytes(record))
        with self.assertRaisesRegex(ValueError,'historical sealed proof drift'):self.reconcile()

    def test_unknown_history_blocks(self):
        self.client.failure=('REST','S1',{'stdout':'1 skipped in 0.1s'})
        self.assertEqual(self.b.execute(),'UNKNOWN')
        with self.assertRaisesRegex(ValueError,'unknown historical run'):self.reconcile()

    def test_mixed_ordinary_failure_and_distinct_run(self):
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED');self.reconcile()
        self.assertFalse((self.client.run_path()/'mixed-after-git.json').exists())
        self.client.failure=None
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()

    def test_mixed_early_ordinary_failure_and_distinct_run(self):
        self.client.early_mixed_failure=True
        self.assertEqual(self.b.execute(),'FAILED');self.reconcile()
        self.assertFalse((self.client.run_path()/'mixed-during-git.json').exists())
        self.client.early_mixed_failure=False
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()

    def test_mixed_close_failure_not_known(self):
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.client.mixed_close_failure=True
        self.assertEqual(self.b.execute(),'UNKNOWN')
        with self.assertRaises(ValueError):self.reconcile()

    def test_mixed_ambiguous_exit_never_repeat(self):
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s','timed_out':True})
        self.assertEqual(self.b.execute(),'UNKNOWN')
        with self.assertRaises(ValueError):self.reconcile()
        with self.assertRaises(ValueError):self.b.execute('r2')
        self.assertFalse(self.client.run_path('r2').exists())

    def test_missing_mandatory_proof_denies_before_new_run(self):
        self.assertEqual(self.b.execute(),'COMPLETED');self.reconcile()
        self.b.preflight=lambda:{**self.b.live,'reconciled':l.history(self.b.coord,{})[0]}
        for name in ('g05.command.json','g05.stdout','setup-g05.json','setup-private.json','first-install-private-identity.json','six-entry.json','six-dispatch.json','six-worker-start.json','six-process.json','mixed-entry.json','mixed-process.json','mixed-native-s1.json','post-effects.json'):
            with self.subTest(name=name):
                path=self.client.run_path()/name;backup=self.b.root/'held-proof';path.rename(backup)
                try:
                    with self.assertRaises((ValueError,OSError)):self.b.execute('r2')
                    self.assertFalse(self.client.run_path('r2').exists())
                finally:backup.rename(path)

    def test_entire_old_middle_last_run_loss(self):
        for rid in ('r1','r2','r3'):
            self.assertEqual(self.b.execute(rid),'COMPLETED');self.reconcile()
        for rid in ('r1','r2','r3'):
            with self.subTest(rid=rid):
                path=self.client.run_path(rid);backup=self.b.root/'held-run';path.rename(backup)
                try:
                    with self.assertRaisesRegex(ValueError,'inventory loss'):self.reconcile()
                    with self.assertRaisesRegex(ValueError,'inventory loss'):self.b.execute('r4')
                    self.assertFalse(self.client.run_path('r4').exists())
                finally:backup.rename(path)
        with self.assertRaisesRegex(ValueError,'duplicate run ID'):self.b.execute('r1')
        path=self.b.coord/c.JOURNAL
        with path.open('ab') as stream:stream.write(b'{')
        with self.assertRaisesRegex(ValueError,'incomplete ledger append'):self.reconcile()

    def test_preserved_prior_generated_loss(self):
        self.assertEqual(self.b.execute(),'COMPLETED');self.reconcile()
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()
        (self.client.run_path('r2')/'prior-generated/go-project/bin/app').unlink()
        with self.assertRaisesRegex(ValueError,'preserved generated output missing'):self.reconcile()

    def pre_effect_run(self,terminal=False,effects=False):
        pre=self.b.preflight()
        with c.new_run(self.b.coord,self.b.session,'r1',{},self.b.session['inputs_sha256'],c.digest(pre),preflight_value=pre) as control:
            self.a.bind_run(control,pre)
            if effects:control.begin_effects()
            if terminal:control.finish('UNKNOWN','b'*64)

    def test_reconcile_proven_pre_effect_missing_terminal(self):
        self.pre_effect_run();path=self.client.run_path();start=(path/'start.json').read_bytes()
        with self.assertRaises(FileNotFoundError):self.reconcile()
        self.assertEqual(l.reconcile_prior(self.a,'r1'),'PROVEN_PRE_EFFECT_NO_START')
        self.assertEqual((path/'start.json').read_bytes(),start);self.assertFalse((path/'terminal.json').exists())
        self.reconcile();self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()
        with self.assertRaisesRegex(ValueError,'duplicate run ID'):self.b.execute('r1')

    def test_reconcile_proven_pre_effect_unknown_terminal(self):
        self.pre_effect_run(terminal=True);path=self.client.run_path();end=(path/'terminal.json').read_bytes()
        self.assertEqual(l.reconcile_prior(self.a,'r1'),'PROVEN_PRE_EFFECT_NO_START')
        self.assertEqual((path/'terminal.json').read_bytes(),end)
        self.reconcile();self.assertEqual(self.b.execute('r2'),'COMPLETED')

    def test_reconcile_effectful_without_seal_denied(self):
        self.pre_effect_run(effects=True)
        with self.assertRaisesRegex(ValueError,'missing retained original run proof'):l.reconcile_prior(self.a,'r1')
        self.assertFalse((self.client.run_path()/'reconciliation.json').exists())

    def test_reconcile_current_effect_drift_denied(self):
        self.pre_effect_run()
        (self.b.prepared/'workspace/go-project/bin/app').write_bytes(b'unwitnessed')
        with self.assertRaisesRegex(ValueError,'current effects/ledger drift'):l.reconcile_prior(self.a,'r1')
        self.assertFalse((self.client.run_path()/'reconciliation.json').exists())

    def test_reconcile_original_sealed_outcome(self):
        with patch.object(c.Run,'finish',side_effect=RuntimeError('synthetic interrupted final receipt')):
            with self.assertRaisesRegex(RuntimeError,'interrupted final receipt'):self.b.execute()
        path=self.client.run_path();self.assertTrue((path/'run-proof.json').exists());self.assertFalse((path/'terminal.json').exists())
        self.assertEqual(l.reconcile_prior(self.a,'r1'),'ORIGINAL_SEALED_KNOWN_OUTCOME')
        self.assertFalse((path/'terminal.json').exists());self.reconcile()
        self.assertEqual(self.b.execute('r2'),'COMPLETED');self.reconcile()


if __name__=='__main__':unittest.main(verbosity=2)
