"""STOP-RECOVERY V1.1 incremental contract tests, inert input/exception seams."""
import contextlib
import io
import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from clients import observe_dev003_six_rev15 as six
from clients import observe_dev003_mixed_rev15 as mixed


class StopRecoveryInteraction(unittest.TestCase):
    def test_label_contains_exact_run_phase_and_ordinal(self):
        control = SimpleNamespace(start={'run_id': 'synthetic-run'}, phase='SIX')
        for i, (case, route) in enumerate(
                ((case, route) for case in six.CASES for route in ('Direct', 'REST', 'MCP')), 1):
            value = six.action_label(control, route, case, row=i)
            self.assertIn('ACTION_REQUIRED', value)
            self.assertIn('run=synthetic-run', value)
            self.assertIn('phase=SIX', value)
            self.assertIn(f'row={i:02d}/18', value)
            self.assertIn(f'route={route}', value)
            self.assertIn(f'case={case[0]}', value)
        with self.assertRaises(ValueError):
            six.action_label(control, 'Direct', six.CASES[0], row=2)

    def test_only_literal_continue(self):
        for answer in ('CONTINUE', 'STOP', '继续', '', ' CONTINUE', 'CONTINUE '):
            with self.subTest(answer=answer), patch.object(sys.stdin, 'isatty', return_value=True), patch('builtins.input', return_value=answer):
                if answer == 'CONTINUE':
                    six.operator_admission('Direct', six.CASES[0])
                else:
                    with self.assertRaises(six.AdmissionDeclined):
                        six.operator_admission('Direct', six.CASES[0])

    def test_eof_declines_without_text(self):
        with patch.object(sys.stdin, 'isatty', return_value=True), patch('builtins.input', side_effect=EOFError('sensitive')):
            with self.assertRaises(six.AdmissionDeclined) as exc:
                six.operator_admission('Direct', six.CASES[0])
        self.assertEqual(exc.exception.category, 'EOF')
        self.assertNotIn('sensitive', str(exc.exception))

    def test_unavailable_tty_is_not_a_proved_decline(self):
        with patch.object(sys.stdin, 'isatty', return_value=False), patch('builtins.input') as ask:
            with self.assertRaises(RuntimeError) as exc:
                six.operator_admission('Direct', six.CASES[0])
            self.assertNotIsInstance(exc.exception, six.AdmissionDeclined)
            ask.assert_not_called()

    def test_nested_diagnostic_redacts_messages_and_names(self):
        class TOKEN_SECRET(Exception):
            pass
        exc = ExceptionGroup('secret group', [RuntimeError('secret URL'),
                ExceptionGroup('secret nested', [ValueError('secret text'), TOKEN_SECRET('secret')])])
        value = six.diagnostic_snapshot(exc, phase='SIX', stage='MCP_INITIALIZE', completed=0)
        self.assertEqual(value['categories'], ['RuntimeError', 'ValueError', 'OTHER'])
        self.assertEqual(value['stage'], 'MCP_INITIALIZE')
        self.assertFalse(value['truncated'])
        self.assertFalse(value['unavailable'])
        raw = json.dumps(value)
        self.assertNotIn('secret', raw.lower())
        self.assertNotIn('TOKEN_SECRET', raw)

    def test_diagnostic_leaf_and_depth_limits(self):
        value = six.diagnostic_snapshot(ExceptionGroup('x', [ValueError('x')]*20),
                                        phase='SIX', stage='ADMISSION', route='Direct', case='S1', completed=0)
        self.assertEqual(len(value['categories']), 16)
        self.assertTrue(value['truncated'])
        deep = RuntimeError('x')
        for _ in range(6):
            deep = ExceptionGroup('x', [deep])
        value = six.diagnostic_snapshot(deep, phase='SIX', stage='MCP_LIST_TOOLS', completed=0)
        self.assertTrue(value['truncated'])
        self.assertLessEqual(len(value['categories']), 16)

    def test_factual_note_and_action_tokens_are_distinct(self):
        import repeatable_dev_local as l
        with patch.object(sys.stdin,'isatty',return_value=True):
            for value in ('CONTINUE','STOP','continue','', 'continue please'):
                with self.subTest(value=value),patch('builtins.input',return_value=value),self.assertRaises(ValueError):
                    l.note('actual facts')
            with patch('builtins.input',return_value='Inert actual factual observation of current effects.'):
                self.assertIn('factual observation',l.note('actual facts'))

    def test_unknown_stage_is_rejected_not_logged(self):
        with self.assertRaises(ValueError):
            six.diagnostic_snapshot(RuntimeError('x'), phase='SIX', stage='SECRET_URL', completed=0)

    def test_labelled_mixed_gate_uses_bound_group(self):
        control = SimpleNamespace(start={'run_id': 'synthetic-run'}, phase='MIXED')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(six, 'operator_admission') as ask:
            six.labelled_admission(control, 'MIXED-native', mixed.S1)
        ask.assert_called_once_with('MIXED-native', mixed.S1)
        self.assertIn('ACTION_REQUIRED', out.getvalue())
        self.assertIn('phase=MIXED', out.getvalue())
        self.assertIn('route=MIXED-native', out.getvalue())


class StopRecoveryPrefix(unittest.TestCase):
    """Real client bodies with existing O1 inert product and file seams.

    A checkpoint receipt is a candidate only until the parent validates all
    positive history and physical proof. Never infer qualified resource reuse.
    """
    def setUp(self):
        from test_rev18_o1 import O1Tests
        self.o = O1Tests('test_complete_and_sealed_history')
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.b, self.client = self.o.b, self.o.client
        original = self.b.six['run']
        def run(control, prepared, **kwargs):
            control.stop_recovery_v11 = True
            control.diagnostics_v11 = True
            return original(control, prepared, **kwargs)
        self.b.six['run'] = run

    def decline(self, route, case):
        from repeatable_dev_control import read
        original = self.client.admit
        def admit(actual_route, actual_case):
            if (actual_route, actual_case[0]) == (route, case):
                raise six.AdmissionDeclined('STOP')
            original(actual_route, actual_case)
        with patch.object(six, 'operator_admission', side_effect=admit):
            self.b.execute()
        return self.client.run_path()

    def test_decline_at_zero_keeps_positive_stop_candidate_and_no_intent(self):
        from repeatable_dev_control import read
        path = self.decline('Direct', 'S1')
        raw = read(path/'six-stop.json')['raw']
        self.assertEqual(raw['count'], 0)
        self.assertEqual(raw['next_index'], 1)
        self.assertEqual(raw['reason'], 'STOP')
        self.assertFalse(list(path.glob('six-intent-*.json')))
        self.assertFalse(any(x[0] == 'exec' for x in self.client.calls))
        self.assertFalse((path/'mixed-entry.json').exists())
        self.assertNotEqual(read(path/'terminal.json')['terminal'], 'COMPLETED')

    def test_mid_prefix_binds_original_qualified_role_and_intent(self):
        import repeatable_dev_control as c
        path = self.decline('REST', 'S1')
        stop = c.read(path/'six-stop.json')['raw']
        self.assertEqual(stop['count'], 1)
        self.assertEqual(stop['next_index'], 2)
        self.assertEqual(len(list(path.glob('six-intent-*.json'))), 1)
        intent = c.read(path/'six-intent-01.json')['raw']
        self.assertEqual(intent['request'], six.arguments(six.CASES[0]))
        self.assertEqual(intent['prior_prefix_sha256'], c.digest({}))
        self.assertEqual(stop['prefix_sha256'], c.digest({
            'six-intent-01.json': c.digest(c.read(path/'six-intent-01.json')),
            'Direct-S1.json': c.digest(c.read(path/'Direct-S1.json')),
            'child-role-Direct-S1.json': c.digest(c.read(path/'child-role-Direct-S1.json')),
        }))
        self.assertEqual([x for x in self.client.calls if x[0] == 'exec'], [('exec', 'Direct', 'S1')])

    def test_intent_write_failure_never_invokes_request(self):
        import repeatable_dev_control as c
        original = c.save
        def save(path, value):
            if path.name == 'six-intent-01.json':
                raise OSError('inert exclusive intent write failure')
            return original(path, value)
        with patch.object(c, 'save', side_effect=save):
            self.assertEqual(self.b.execute(), 'UNKNOWN')
        self.assertFalse(any(x[0] == 'exec' for x in self.client.calls))
        self.assertFalse((self.client.run_path()/'six-stop.json').exists())

    def test_pre_first_handshake_failure_is_positive_candidate_only(self):
        import repeatable_dev_control as c
        self.client.bad_status=True
        self.assertEqual(self.b.execute(),'UNKNOWN')
        path=self.client.run_path();stop=c.read(path/'six-stop.json')['raw']
        terminal=c.read(path/'client-terminal.json')['raw']
        diagnostic=c.read(path/'six-diagnostic.json')['raw']
        self.assertEqual(stop['reason'],'PRE_REQUEST_FAILURE')
        self.assertEqual(stop['stage'],'STATUS_COMPARISON')
        self.assertEqual(stop['count'],0)
        self.assertEqual(terminal['terminal'],'STOP_CANDIDATE')
        self.assertTrue(terminal['context_exit_ok'] and terminal['service_closed'])
        self.assertEqual(stop['diagnostic_sha256'],c.digest({k:v for k,v in diagnostic.items() if k!='terminal_sha256'}))
        self.assertFalse(any(x[0]=='exec' for x in self.client.calls))

    def test_unqualified_role_does_not_advance_or_emit_stop(self):
        self.o.bad = 'Direct-S1.json'
        self.o.mode = 'missing'
        self.assertEqual(self.b.execute(), 'UNKNOWN')
        path = self.client.run_path()
        self.assertTrue((path/'six-intent-01.json').exists())
        self.assertFalse((path/'six-intent-02.json').exists())
        self.assertFalse((path/'six-stop.json').exists())
        self.assertFalse((path/'mixed-entry.json').exists())


class StopRecoveryPhysical(unittest.TestCase):
    def test_output_sample_empty_is_positive_not_absent(self):
        import repeatable_dev_local as l
        inputs={'runtime':['cpython-314','cpython-314','9.0.0','9.0.0']}
        l.validate_stop_output_sample({}, {}, inputs, 0)
        with self.assertRaises(ValueError):
            l.validate_stop_output_sample({}, None, inputs, 0)

    def test_output_before_qualified_case_denied(self):
        import repeatable_dev_local as l
        inputs={'runtime':['cpython-314','cpython-314','9.0.0','9.0.0']}
        for name,count in [('go-project/bin/app',15),('py-direct/.pytest_cache/README.md',0),
                           ('py-pipenv/.pytest_cache/README.md',6)]:
            value={'sha256':'a'*64,'size':1}
            with self.subTest(name=name), self.assertRaises(ValueError):
                l.validate_stop_output_sample({name:value},{name:{'bytes':value,'identity':[1,2],'mode':384}},inputs,count)

    def test_last_qualified_build_matches_actual_map(self):
        import repeatable_dev_local as l
        inputs={'runtime':['cpython-314','cpython-314','9.0.0','9.0.0']}
        name='go-project/bin/app';value={'sha256':'a'*64,'size':10}
        sample={name:{'bytes':value,'identity':[1,2],'mode':448}}
        l.validate_stop_output_sample({name:value},sample,inputs,16,dict(value,path=name))
        with self.assertRaises(ValueError):
            l.validate_stop_output_sample({name:value},sample,inputs,17,dict(value,path=name,sha256='b'*64))

    def test_initial_second_run_setup_and_physical_proof(self):
        import repeatable_dev_local as l
        import repeatable_dev_control as c
        from test_rev18_h1 import H1Tests
        h=H1Tests('test_exact_positive_disposition_only_two_writes')
        h.setUp();self.addCleanup(h.doCleanups)
        h.legal();h.successor()
        h.client.stop_at=('Direct','S1')
        self.assertEqual(h.b.execute('r2'),'UNKNOWN')
        path=h.coord/'runs/r2';start=c.read_start(path)
        binding,pre,files,physical,sample=l.initial_six_setup(path,start)
        self.assertEqual(binding,c.run_binding(start))
        self.assertEqual(sample,c.read(h.path/'reconciliation.json')['raw']['output_sample'])
        self.assertIn('six-process.json',files)
        self.assertNotIn('mixed/private/git-state',physical['directories'])
        self.assertNotIn('mixed/workspace/.gateway-backups',physical['directories'])
        self.assertEqual((path/'mixed/workspace/py-direct/safe.txt').read_bytes(),b'INITIAL\\n'.replace(b'\\n',b'\n'))
        # Only a disposable synthetic counterexample; actual history untouched.
        (path/'mixed/private/git-state').mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            l.initial_six_setup(path,start)


    def test_exact_old_client_bytes_preserve_original_oracle(self):
        import hashlib
        from pathlib import Path
        import repeatable_dev_local as l
        import repeatable_dev_fixtures as f
        from test_rev18_h1 import H1Tests
        h=H1Tests('test_exact_positive_disposition_only_two_writes')
        h.setUp();self.addCleanup(h.doCleanups)
        root=h.root/'historical-oracle-only';root.mkdir(mode=0o700)
        (root/'clients').mkdir(mode=0o700)
        rows=dict(l.H1_ORIGINAL_CLIENT_SHA256)
        for rel,expected in rows.items():
            raw=(Path(__file__).resolve().parent/'historical_oracle'/Path(rel).name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),expected)
            f.write_new(root/rel,raw)
        modules=tuple(sys.modules[n] for n in ('_rev15_six','_rev15_mixed'))
        calls=list(h.client.calls)
        old_six,old_mixed=l.h1_client_oracles(root,rows)
        self.assertIsNot(old_six,vars(modules[0]))
        self.assertIsNot(old_mixed,vars(modules[1]))
        view=l.H1ReadOnlyView(h.path,h.start)
        self.assertEqual(old_mixed['six_receipts'](view,old_six,root/'clients/observe_dev003_six_rev15.py'),
                         view.six_hashes())
        self.assertEqual(tuple(sys.modules[n] for n in ('_rev15_six','_rev15_mixed')),modules)
        self.assertEqual(h.client.calls,calls)
        old=root/'clients/observe_dev003_six_rev15.py'
        old.write_bytes(old.read_bytes()+b'\n# inert drift\n')
        with self.assertRaises(ValueError):l.h1_client_oracles(root,rows)


class StopRecoverySettlement(unittest.TestCase):
    def setUp(self):
        import tempfile
        import pathlib
        import os
        import repeatable_dev_local as l
        import repeatable_dev_control as c
        self.l=l;self.c=c
        tmp=tempfile.TemporaryDirectory(prefix='s0-h-inert-evidence-');self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name).resolve()
        self.coord=self.root/'rev15-control'
        self.path=self.root/'operation.json'
        self.binding={'run_id':'synthetic-old-run','worker_pid':1001,'parent_pid':1000,
            'expected_child_argv':['/inert/python','-m','pytest','-q'],'expected_child_cwd':'/inert/project',
            'original_event_window':[100,500], 'covered_requests':[{'route':'Direct','case':'S1'}]}
        p=patch.object(l,'s0_h_operation_binding',return_value=self.binding);p.start();self.addCleanup(p.stop)
        self.payload={'observer':'Synthetic personal operator','source':'Inert direct original prompt observation',
            'facts':'Synthetic actual observed first gate input; no admitted request.',
            'limits':'Inert firsthand observation only, no exhaustive descendant proof.',
            'scope_confirmed':True,'contradictory_facts':[],
            'method':'DIRECT_FIRST_GATE_OBSERVATION','stage':'FIRST_ACTION_GATE','action':'STOP',
            'admitted':False,'earlier_requests':[],'other_admission_channels':'NONE_CONFIRMED',
            'sequence':'Observed the original prompt after handshake and entered STOP before invocation.'}
        self.value={'schema':l.S0_H_OPERATION_SCHEMA,'binding':self.binding,
            'variant':'FIRST_ADMISSION_NOT_GRANTED','provenance':'FIRSTHAND_ATTESTATION',
            'event_interval':[200,210],'collected_epoch':600,'payload':self.payload,'retained_record':None}

    def check(self):
        if self.path.exists():
            self.path.write_bytes(self.c.canonical_bytes(self.value))
        else:
            self.c.save(self.path,self.value)
        return self.l.s0_h_validate_operation(self.coord,{},self.path,self.c.digest(self.value),700)

    def test_firsthand_gate_evidence_is_limited_and_exact(self):
        actual,sample=self.check()
        self.assertEqual(actual,self.value)
        self.assertEqual(sample['bytes']['sha256'],self.c.digest(self.value))

    def test_generic_no_interference_is_not_settlement(self):
        self.value['payload']={'facts':'No interference observed; idle now.'}
        with self.assertRaises(ValueError):self.check()

    def test_unknown_admission_and_unsettled_child_refused(self):
        self.value['payload']['admitted']=None
        with self.assertRaises(ValueError):self.check()
        self.value['payload']['admitted']=True
        with self.assertRaises(ValueError):self.check()

    def test_contradiction_or_other_channel_refused(self):
        self.payload['contradictory_facts']=['synthetic possible admission elsewhere']
        with self.assertRaises(ValueError):self.check()
        self.payload['contradictory_facts']=[]
        self.payload['other_admission_channels']='UNKNOWN'
        with self.assertRaises(ValueError):self.check()

    def test_wrong_original_run_or_time_refused(self):
        self.value['binding']=dict(self.binding,run_id='wrong')
        with self.assertRaises(ValueError):self.check()
        self.value['binding']=self.binding;self.value['event_interval']=[200,501]
        with self.assertRaises(ValueError):self.check()

    def cessation(self):
        self.value['variant']='ORIGINAL_OPERATION_CESSATION_OBSERVED'
        self.value['payload']={k:self.payload[k] for k in ('observer','source','facts','limits','scope_confirmed','contradictory_facts')}
        self.value['payload'].update(method='DIRECT_ORIGINAL_CHILD_WAIT_OBSERVATION',
            source='Inert original direct-child wait record observed by operator.',
            facts='Synthetic direct child waited to exit in original event interval.',
            child_pid=1002,worker_pid=1001,route='Direct',case='S1',
            argv=self.binding['expected_child_argv'],cwd=self.binding['expected_child_cwd'],
            wait_method='ORIGINAL_DIRECT_CHILD_EXIT_OBSERVED',exit_code=0,admission='UNKNOWN')

    def test_original_direct_child_cessation_only(self):
        self.cessation();self.check()
        for field,value in [('child_pid',1001),('child_pid',1000),('route','REST'),('cwd','/wrong'),
                            ('wait_method','PHASE_WORKER_RETURNED'),('exit_code',None),('worker_pid',1010)]:
            before=self.value['payload'][field];self.value['payload'][field]=value
            with self.subTest(field=field), self.assertRaises(ValueError):self.check()
            self.value['payload'][field]=before

    def test_retained_witness_requires_same_original_bytes_and_inode(self):
        witness=self.root/'original-witness.json'
        raw={'schema':'S0_H_CONTEMPORANEOUS_ORIGINAL_OBSERVATION_V1','binding':self.binding,
            'variant':self.value['variant'],'event_interval':self.value['event_interval'],'payload':self.payload}
        self.c.save(witness,raw)
        _,sample=self.l.h1_json(witness)
        self.value['provenance']='RETAINED_RECORD'
        self.value['retained_record']={'path':str(witness),'sample':sample}
        # A normalized post-event copy is not an original source format.
        # No supported original witness exists in this fixed old client.
        with self.assertRaises(ValueError):self.check()
        # Test-only same-byte replacement; never actual original history.
        old=witness.with_name('old-inode');witness.rename(old);self.c.save(witness,raw)
        with self.assertRaises(ValueError):self.check()


class StopRecoveryS0H(unittest.TestCase):
    """Exact-shaped second interrupted run; all state and observations inert."""
    def setUp(self):
        import copy
        import os
        import time
        from pathlib import Path
        import repeatable_dev_control as c
        import repeatable_dev_local as l
        import repeatable_dev_fixtures as f
        from test_rev18_h1 import H1Tests
        self.c,self.l,self.f=c,l,f
        h=H1Tests('test_exact_positive_disposition_only_two_writes');h.setUp();self.addCleanup(h.doCleanups)
        self.h=h;self.root=h.root;self.coord=h.coord
        # Complete the 11-file synthetic H1 output sample without actual execution.
        workspace=self.root/'workspace'
        generated=f.generated_paths(*h.b.runtime,o1=True)
        for name in sorted(n for n in generated if n!='go-project/bin/app')[:10]:
            p=workspace/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);f.write_new(p,b'inert historical cache')
        h.legal();rec,outputs=h.successor()
        self.assertEqual(len(outputs),11)
        self.old_path=self.root/'s0-original-bundle.json'
        inputs=copy.deepcopy(h.b.inputs)
        q=dict(h.old['qualification'],external_head=l.S0_H_OLD_HEAD,external_tree=l.S0_H_OLD_TREE,
               external_index_sha256=l.S0_H_OLD_INDEX,package_sha256=h.new_sha,inputs_sha256=c.digest(inputs))
        h.b.session.update(qualification_sha256=c.digest(q),inputs_sha256=c.digest(inputs))
        owner=dict(h.old['owner'],approval_ref=l.S0_H_OLD_APPROVAL,qualification_sha256=c.digest(q),
                   inputs_sha256=c.digest(inputs),expires_epoch=h.b.session['expires_epoch'])
        h.b.session['owner_decision_sha256']=c.digest(owner)
        h.b.live.update({k:h.b.session[k] for k in ('inputs_sha256','qualification_sha256','owner_decision_sha256')})
        h.b.live['live_checks_sha256']=c.digest({'note':h.a.note,'reconciled':rec})
        self.old={'session':copy.deepcopy(h.b.session),'inputs':inputs,'owner':owner,'qualification':q,'legacy':h.old['legacy']}
        c.save(self.old_path,self.old);self.old_sha=c.digest(self.old)
        def interrupted(service,case):
            # Synthetic admission and lost response. No real child.
            raise ExceptionGroup('inert lost response',[RuntimeError('inert original outcome unknown')])
        before_calls=len(h.client.calls)
        self.no_admission=self._testMethodName=='test_first_gate_not_admitted_positive_disposition'
        if self.no_admission:
            def gate(route,case):
                if (route,case[0])==('Direct','S1'):
                    raise ExceptionGroup('inert original SDK gate envelope',[EOFError('inert original first gate EOF')])
                raise AssertionError('unexpected original later gate')
            h.patch(six,'operator_admission',gate)
        self.h.client.o1_launch=interrupted
        self.assertEqual(h.b.execute('r2'),'UNKNOWN')
        self.path=self.coord/'runs/r2';start=c.read_start(self.path)
        self.terminal=c.read(self.path/'terminal.json')
        self.ledger=(self.coord/c.JOURNAL).read_bytes()
        self.calls=list(h.client.calls)
        if self.no_admission:
            self.assertFalse(any(x[0]=='exec' for x in self.calls[before_calls:]))
        else:
            self.assertIn(('exec','Direct','S1'),self.calls[before_calls:])
        self.assertEqual(c.read(self.path/'client-terminal.json')['raw']['observed_success_count'],0)
        summary={'start':c.digest(start),'effects':c.digest(c.read(self.path/'effect-intent.json')),
                 'terminal':c.digest(self.terminal),'client_terminal':c.digest(c.read(self.path/'client-terminal.json')),
                 'six_process':c.digest(c.read(self.path/'six-process.json')),'bundle':self.old_sha,
                 'h1_resolution':c.digest(c.read(h.path/'reconciliation.json')),
                 'archive_sample':c.digest(l.h1_archive_sample(self.path,l.original_preflight(self.path,start)))}
        h.patch(l,'S0_H_RUN','r2');h.patch(l,'S0_H_OLD_PACKAGE',h.new_sha);h.patch(l,'S0_H_SUMMARY',c.digest(summary))
        rows=l.h1_package(h.newpkg,h.new_sha)
        h.patch(l,'H1_ORIGINAL_CLIENT_SHA256',{n:v for n,v in rows.items() if n.startswith('clients/')})
        self.package=self.root/'stop-control';self.package.mkdir(mode=0o700);(self.package/'clients').mkdir(mode=0o700)
        rows=[]
        for name in sorted(l.H1_PACKAGE_FILES):
            raw=(h.newpkg/name).read_bytes()
            if name=='repeatable_dev_local.py':raw+=b'\n# synthetic next package identity\n'
            f.write_new(self.package/name,raw)
            import hashlib
            rows.append(hashlib.sha256(raw).hexdigest()+'  '+name)
        raw=('\n'.join(rows)+'\n').encode();f.write_new(self.package/'PACKAGE.sha256',raw)
        self.package_sha=hashlib.sha256(raw).hexdigest()
        self.evidence_path=self.root/'operation-evidence.json';self.grant_path=self.root/'s0-grant.json'
        proof=l.s0_h_original_prefix(self.coord,self.old_path)
        self.assertEqual(proof['actual_qualification'],'BLOCKED_ORIGINAL_OPERATION_UNRESOLVED')
        binding=l.s0_h_operation_binding(self.coord,proof)
        now=int(time.time())
        # Positive synthetic firsthand completion evidence is separate from
        # the indistinguishable zero-receipt inventory; no actual claim.
        payload={'observer':'inert original observer','method':'DIRECT_ORIGINAL_CHILD_WAIT_OBSERVATION',
            'source':'Inert contemporaneous observation of exact original synthetic child wait',
            'facts':'Inert observation of the same original simulated request child normal exit',
            'limits':'Synthetic direct child only; no historical success or descendant assertion.',
            'scope_confirmed':True,'contradictory_facts':[],'child_pid':binding['worker_pid']+100,
            'worker_pid':binding['worker_pid'],'route':'Direct','case':'S1',
            'argv':binding['expected_child_argv'],'cwd':binding['expected_child_cwd'],
            'wait_method':'ORIGINAL_DIRECT_CHILD_EXIT_OBSERVED','exit_code':0,'admission':'ADMITTED'}
        variant='ORIGINAL_OPERATION_CESSATION_OBSERVED'
        if self.no_admission:
            variant='FIRST_ADMISSION_NOT_GRANTED'
            payload={'observer':'inert original operator','method':'DIRECT_FIRST_GATE_OBSERVATION',
                'source':'Inert observation at actual original first action gate',
                'facts':'Inert EOF observed at the first Direct S1 action gate before invocation.',
                'limits':'Inert firsthand gate observation only; not exhaustive process evidence.',
                'scope_confirmed':True,'contradictory_facts':[],
                'stage':'FIRST_ACTION_GATE','action':'EOF','admitted':False,'earlier_requests':[],
                'other_admission_channels':'NONE_CONFIRMED',
                'sequence':'Synthetic observer saw the first gate and actual EOF before admission.'}
        self.evidence={'schema':l.S0_H_OPERATION_SCHEMA,'binding':binding,
            'variant':variant,'provenance':'FIRSTHAND_ATTESTATION',
            'event_interval':[binding['original_event_window'][0]]*2,'collected_epoch':now,
            'payload':payload,'retained_record':None}
        self.facts=l.S0_H_NOTE_PREFIX+'Inert observed original-operation settlement and actual current facts.'
        h.patch(l,'note',lambda prompt:self.facts)

    def put_evidence(self):
        c=self.c
        if self.evidence_path.exists():self.evidence_path.write_bytes(c.canonical_bytes(self.evidence))
        else:c.save(self.evidence_path,self.evidence)
        return c.digest(self.evidence)

    def qualify(self):
        return self.l.s0_h_qualify(self.coord,self.old_path,self.old_sha,self.evidence_path,
            self.c.digest(self.evidence),self.package,self.package_sha)

    def make_grant(self):
        import time
        c,l=self.c,self.l
        self.put_evidence();candidate=self.qualify()
        now=int(time.time())
        scope=dict(candidate['scope'],new_external={'head':'e'*40,'tree':'f'*40,'index_sha256':'1'*64},
                   qualified_epoch=candidate['observed_epoch'],issued_epoch=now,expires_epoch=now+3600)
        inputs=dict(self.old['inputs'],package_sha256=self.package_sha,six_path=str(self.package/'clients/observe_dev003_six_rev15.py'))
        q={'kind':'S0_H_EXACT_CODE_AND_INPUT_QUALIFICATION','scope_sha256':c.digest(scope),
           'candidate_sha256':candidate['candidate_sha256'],'candidate_ref':l.H1_PR_URL+'#issuecomment-123',
           'design_blob':l.S0_H_DESIGN,'inputs_sha256':scope['inputs_sha256'],'package_sha256':self.package_sha,
           'external':scope['new_external'],'operation_sha256':scope['operation_sha256'],
           'standards':l.H1_PR_URL+'#pullrequestreview-123','spec':l.H1_PR_URL+'#pullrequestreview-124'}
        owner={'decision':l.S0_H_DECISION,'scope_sha256':c.digest(scope),'qualification_sha256':c.digest(q),
               'operation_sha256':scope['operation_sha256'],'trusted_toolchain_sha256':c.digest(l.verify_trusted_profile(inputs)),
               'risk_accepted':True,'historical_launch_uncertainty_accepted':True,'approval_ref':l.H1_PR_URL+'#issuecomment-124'}
        self.grant={'kind':l.S0_H_GRANT,'scope':scope,'inputs':inputs,'qualification':q,'owner':owner}
        c.save(self.grant_path,self.grant)

    def reconcile(self):
        return self.l.reconcile_s0_h(self.root,self.coord,'r2',self.grant_path,self.c.digest(self.grant),self.package,self.package_sha)

    def untouched(self):
        self.assertEqual(self.c.read(self.path/'terminal.json'),self.terminal)
        self.assertFalse((self.path/'reconciliation.json').exists())
        self.assertEqual((self.coord/self.c.JOURNAL).read_bytes(),self.ledger)
        self.assertEqual(self.h.client.calls,self.calls)

    def test_lost_response_no_operation_evidence_stays_unresolved(self):
        with self.assertRaises((ValueError,OSError)):self.qualify()
        self.untouched()
        self.evidence['payload']['wait_method']='PHASE_WORKER_RETURNED';self.put_evidence()
        with self.assertRaises(ValueError):self.qualify()
        self.untouched()

    def test_exact_positive_settlement_and_append_only_history(self):
        c,l=self.c,self.l
        self.make_grant();self.assertEqual(self.reconcile(),l.S0_H_KIND)
        self.assertEqual(c.read(self.path/'terminal.json'),self.terminal)
        self.assertEqual(self.h.client.calls,self.calls)
        self.assertTrue((self.coord/c.JOURNAL).read_bytes().startswith(self.ledger))
        rows=c.journal_rows(self.coord,c.domain_identity(self.coord))
        self.assertEqual([r['kind'] for r in rows[-4:]],['START','EFFECTS','TERMINAL','RECONCILED'])
        rec,outputs,sample=l.history(self.coord,{},return_h1=True)
        self.assertEqual(set(rec),{'r1','r2'});self.assertEqual(outputs,{});self.assertEqual(sample,{})
        with self.assertRaises(ValueError):self.reconcile()

    def test_changed_original_evidence_during_note_preserves_original(self):
        self.make_grant()
        def drift(prompt):
            self.evidence['payload']['facts']='Synthetic changed original observation after first sample.'
            self.put_evidence()
            return self.facts
        with patch.object(self.l,'note',side_effect=drift), self.assertRaises(ValueError):self.reconcile()
        self.untouched()

    def test_torn_s0_h_record_and_ledger_refuses_reuse_without_repair(self):
        c,l=self.c,self.l
        self.make_grant()
        original=c.append_journal
        def interrupted(coordinator,domain,run_id,kind,record_sha256,run_identity):
            if run_id=='r2' and kind=='RECONCILED':
                raise OSError('inert append interruption after exclusive record save')
            return original(coordinator,domain,run_id,kind,record_sha256,run_identity)
        with patch.object(c,'append_journal',interrupted),self.assertRaises(OSError):
            self.reconcile()
        raw=(self.path/'reconciliation.json').read_bytes()
        self.assertEqual(c.read(self.path/'terminal.json'),self.terminal)
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),self.ledger)
        with self.assertRaises(ValueError):l.history(self.coord,{})
        with self.assertRaises(ValueError):self.reconcile()
        self.assertEqual((self.path/'reconciliation.json').read_bytes(),raw)
        self.assertEqual((self.coord/c.JOURNAL).read_bytes(),self.ledger)
        self.assertEqual(self.h.client.calls,self.calls)

    def test_s0_h_final_zero_map_drift_preserves_original(self):
        self.make_grant()
        def drift(prompt):
            target=self.root/'workspace/go-project/bin/app'
            self.f.write_new(target,b'inert unexpected output')
            return self.facts
        with patch.object(self.l,'note',side_effect=drift),self.assertRaises(ValueError):
            self.reconcile()
        self.untouched()


    def test_first_gate_not_admitted_positive_disposition(self):
        self.make_grant()
        self.assertEqual(self.reconcile(),self.l.S0_H_KIND)
        self.assertEqual(self.c.read(self.path/'terminal.json'),self.terminal)
        self.assertEqual(self.l.history(self.coord,{},return_h1=True)[1:],({},{}))

    def test_wrong_purpose_stale_or_changed_grant_refused(self):
        import copy,time
        c=self.c;self.make_grant();good=copy.deepcopy(self.grant)
        for field,value in [('kind','H1_RECONCILIATION_ONLY_V1'),('expires_epoch',int(time.time())),
                            ('operation_sha256','0'*64),('old_ledger_sha256','0'*64),
                            ('new_package_sha256',self.l.S0_H_OLD_PACKAGE),('uid',0),
                            ('old_bundle_sha256','0'*64),('old_inputs_sha256','0'*64),
                            ('h1_resolution_sha256','0'*64),('host_sha256','0'*64)]:
            grant=copy.deepcopy(good)
            if field=='kind':
                grant[field]=value
            else:
                grant['scope'][field]=value
            grant['qualification']['scope_sha256']=c.digest(grant['scope'])
            grant['owner']['scope_sha256']=c.digest(grant['scope'])
            grant['owner']['qualification_sha256']=c.digest(grant['qualification'])
            self.grant=grant;self.grant_path.write_bytes(c.canonical_bytes(grant))
            with self.subTest(field=field), self.assertRaises((ValueError,OSError)):
                self.reconcile()
            self.untouched()
        self.grant=good

    def test_original_operation_evidence_lost_after_resolution_blocks_history(self):
        self.make_grant()
        self.assertEqual(self.reconcile(),self.l.S0_H_KIND)
        self.evidence_path.unlink()
        with self.assertRaises((ValueError,OSError)):
            self.l.history(self.coord,{})

    def test_wrong_run_summary_or_extra_file_never_qualifies(self):
        self.put_evidence()
        for name,value in [('S0_H_RUN','wrong-run'),('S0_H_SUMMARY','0'*64),('S0_H_OLD_INDEX','0'*64)]:
            with self.subTest(name=name), patch.object(self.l,name,value), self.assertRaises((ValueError,OSError)):
                self.qualify()
            self.untouched()
        self.c.save(self.path/'unexpected.json',{'synthetic':'extra record'})
        with self.assertRaises(ValueError):self.qualify()
        self.untouched()

    def test_s0_h_then_known_stop_then_ordinary_successor(self):
        import copy,time
        h=self.h;c=self.c;l=self.l
        self.make_grant();self.assertEqual(self.reconcile(),l.S0_H_KIND)
        inputs=h.b.inputs
        inputs.clear();inputs.update(copy.deepcopy(self.grant['inputs']))
        h.b.six_path=self.package/'clients/observe_dev003_six_rev15.py'
        q=dict(self.old['qualification'],package_sha256=self.package_sha,inputs_sha256=c.digest(inputs),
               external_head='e'*40,external_tree='f'*40,external_index_sha256='1'*64,
               stop_recovery_design=l.S0_H_DESIGN,record_known_stop=True,
               standards=l.H1_PR_URL+'#pullrequestreview-301',spec=l.H1_PR_URL+'#pullrequestreview-302')
        session=h.b.session
        session.update(inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q),expires_epoch=int(time.time())+3600)
        owner=dict(self.old['owner'],inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q),
                   expires_epoch=session['expires_epoch'],approval_ref=l.H1_PR_URL+'#issuecomment-301',
                   stop_recovery_design=l.S0_H_DESIGN,record_known_stop=True)
        session['owner_decision_sha256']=c.digest(owner)
        bundle={'session':session,'inputs':inputs,'owner':owner,'qualification':q,'legacy':self.old['legacy']}
        bundle_path=self.root/'new-normal.json';c.save(bundle_path,bundle)
        a=h.a;old_note=a.note;paths=dict(a.paths)
        h.patch(l,'verify_pins',lambda *a,**kw:paths)
        a.__dict__.pop('check_immutable',None)
        l.LocalAdapter.__init__(a,self.root,self.coord,bundle,c.digest(bundle),self.package,self.package_sha,bundle_path)
        a.note=old_note;a.enable_stop_recovery();h.b.stop_recovery_authorized=True
        for name in ('preflight','bind_run','g05','initialize_git','first_install','before_phase',
                     'after_phases','after_failure','after_stop','before_mixed_checkpoint','check_immutable'):
            setattr(h.b,name,getattr(a,name))
        h.client.o1_launch=h.o.launch
        h.patch(six,'operator_admission',h.client.admit)
        def decline(route,case):
            if route=='SIX-to-MIXED':raise six.AdmissionDeclined('STOP')
            h.client.admit(route,case)
        h.b.six['operator_admission']=decline
        h.patch(l,'note',lambda prompt:l.STOP_NOTE_PREFIX+'Inert original closure and current compatible effects confirmed.'
                if 'STOP_CURRENT_FACTS_CONFIRMED:' in prompt else old_note)
        self.assertEqual(h.b.execute('r3'),l.STOP_KIND)
        r3=self.coord/'runs/r3'
        self.assertEqual(list((r3/'prior-generated').iterdir()),[])
        rec,outputs,sample=l.history(self.coord,{},return_h1=True)
        self.assertEqual(set(rec),{'r1','r2','r3'})
        self.assertIn('go-project/bin/app',outputs)
        self.assertEqual(outputs['go-project/bin/app'],sample['go-project/bin/app']['bytes'])
        h.b.six['operator_admission']=h.client.admit
        self.assertEqual(h.b.execute('r4'),'COMPLETED')
        r4=self.coord/'runs/r4'
        self.assertEqual(l.h1_archive_sample(r4,l.original_preflight(r4,c.read_start(r4))),sample)
        self.assertEqual(set(l.history(self.coord,{})[0]),{'r1','r2','r3','r4'})
        self.assertEqual(c.read(self.path/'terminal.json'),self.terminal)

    def test_derived_record_cannot_qualify_or_append(self):
        c,l=self.c,self.l
        witness=self.root/'derived-copy.json'
        c.save(witness,{'schema':'S0_H_CONTEMPORANEOUS_ORIGINAL_OBSERVATION_V1',
            'binding':self.evidence['binding'],'variant':self.evidence['variant'],
            'event_interval':self.evidence['event_interval'],'payload':self.evidence['payload']})
        _,sample=l.h1_json(witness)
        self.evidence.update(provenance='RETAINED_RECORD',retained_record={'path':str(witness),'sample':sample})
        self.put_evidence()
        with self.assertRaises(ValueError):self.make_grant()
        self.untouched()
        self.assertFalse(self.grant_path.exists())

    def test_generic_note_does_not_fix_missing_original_observation(self):
        self.evidence['payload']['scope_confirmed']=False;self.put_evidence()
        with self.assertRaises(ValueError):self.qualify()
        self.untouched()


class StopRecoveryLive(unittest.TestCase):
    """Real parent stop code with complete synthetic O1 setup and prior H1."""
    def setUp(self):
        import copy
        from test_rev18_h1 import H1Tests
        import repeatable_dev_control as c
        import repeatable_dev_local as l
        self.c,self.l=c,l
        h=H1Tests('test_exact_positive_disposition_only_two_writes');h.setUp();self.addCleanup(h.doCleanups)
        self.h=h;self.b=h.b;self.a=h.a;self.client=h.client
        h.legal();h.successor()
        inputs=h.b.inputs
        q=dict(h.old['qualification'],package_sha256=h.new_sha,inputs_sha256=c.digest(inputs),
               external_head='e'*40,external_tree='f'*40,external_index_sha256='1'*64,
               stop_recovery_design=l.S0_H_DESIGN,record_known_stop=True,
               standards=l.H1_PR_URL+'#pullrequestreview-201',spec=l.H1_PR_URL+'#pullrequestreview-202')
        session=h.b.session
        session.update(inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q))
        owner=dict(h.old['owner'],inputs_sha256=c.digest(inputs),qualification_sha256=c.digest(q),
                   expires_epoch=session['expires_epoch'],approval_ref=l.H1_PR_URL+'#issuecomment-201',
                   stop_recovery_design=l.S0_H_DESIGN,record_known_stop=True)
        session['owner_decision_sha256']=c.digest(owner)
        bundle={'session':session,'inputs':inputs,'owner':owner,'qualification':q,'legacy':h.old['legacy']}
        self.bundle_path=h.root/'stop-normal-bundle.json';c.save(self.bundle_path,bundle)
        # Preserve the existing inert setup/dispatch seams, use the real adapter
        # for preflight, history, original session, physical proof and sealing.
        old_note=self.a.note
        paths=dict(self.a.paths)
        h.patch(l,'verify_pins',lambda *a,**kw:paths)
        self.a.__dict__.pop('check_immutable',None)
        l.LocalAdapter.__init__(self.a,h.root,h.coord,bundle,c.digest(bundle),h.newpkg,h.new_sha,self.bundle_path)
        self.a.note=old_note
        self.a.enable_stop_recovery()
        self.b.stop_recovery_authorized=True
        for name in ('preflight','bind_run','g05','initialize_git','first_install','before_phase',
                     'after_phases','after_failure','after_stop','before_mixed_checkpoint','check_immutable'):
            setattr(self.b,name,getattr(self.a,name))
        self.facts=l.STOP_NOTE_PREFIX+'Inert actual current closed state and compatible synthetic effect observation.'
        self.decline_at=('Direct','S1');self.mutate=None;self.final_notes=0
        def admit(route,case):
            if (route,case[0])==self.decline_at:
                raise six.AdmissionDeclined('STOP')
            self.client.admit(route,case)
        h.patch(six,'operator_admission',admit)
        # HistoryTests copies the parent namespace; bind both real paths.
        self.b.six['operator_admission']=admit
        def note(prompt):
            if 'STOP_CURRENT_FACTS_CONFIRMED:' in prompt:
                self.final_notes+=1
                if self.mutate is not None:self.mutate()
                return self.facts
            return old_note
        h.patch(l,'note',note)
        self.path=h.coord/'runs/r2'

    def execute(self):
        return self.b.execute('r2')

    def assert_known(self,count):
        c,l=self.c,self.l
        self.assertEqual(self.execute(),l.STOP_KIND)
        self.assertEqual(c.read(self.path/'terminal.json')['terminal'],l.STOP_KIND)
        self.assertEqual(c.read(self.path/'run-proof.json')['raw']['original']['count'],count)
        self.assertFalse((self.path/'mixed-entry.json').exists())
        rec,outputs,sample=l.history(self.h.coord,{},return_h1=True)
        self.assertEqual(set(rec),{'r1','r2'})
        self.assertEqual(outputs,c.read(self.path/'post-effects.json')['raw']['outputs'])
        self.assertEqual(sample,c.read(self.path/'post-effects.json')['raw']['output_sample'])
        return outputs,sample

    def unresolved(self):
        with self.assertRaises((ValueError,OSError,RuntimeError,KeyError)):
            self.execute()
        self.assertEqual(self.final_notes,1,'counterexample must reach the actual final factual note')
        for name in ('post-effects.json','run-proof.json','terminal.json','mixed-entry.json'):
            self.assertFalse((self.path/name).exists(),name)

    def test_live_zero_stop_and_empty_sample(self):
        self.assertEqual(self.assert_known(0),({},{}))

    def test_live_mid_prefix(self):
        self.decline_at=('REST','S1')
        self.assert_known(1)

    def test_after18_before_mixed(self):
        self.decline_at=('SIX-to-MIXED','S1')
        outputs,sample=self.assert_known(18)
        self.assertIn('go-project/bin/app',outputs)
        self.assertEqual(outputs['go-project/bin/app'],sample['go-project/bin/app']['bytes'])

    def test_pre_first_failure(self):
        self.decline_at=None;self.client.bad_status=True
        self.assertEqual(self.assert_known(0),({},{}))

    def test_final_empty_map_drift_refused(self):
        self.mutate=lambda:(self.h.root/'workspace/go-project/bin/app').write_bytes(b'inert unexpected output')
        self.unresolved()

    def test_final_same_byte_inode_replacement_refused(self):
        self.decline_at=('SIX-to-MIXED','S1')
        def mutate():
            p=self.h.root/'workspace/go-project/bin/app'
            import os,stat
            raw=p.read_bytes();mode=stat.S_IMODE(p.stat().st_mode)
            p.rename(self.h.root/'retained-old-app-inode');p.write_bytes(raw);os.chmod(p,mode)
        self.mutate=mutate
        self.unresolved()

    def test_final_lost_predecessor_grant_refused(self):
        self.mutate=lambda:self.h.grant_path.unlink()
        self.unresolved()

    def test_final_authority_file_drift_refused(self):
        self.mutate=lambda:self.bundle_path.write_bytes(b'{}\n')
        self.unresolved()


    def test_final_lost_intent_refused(self):
        self.decline_at=('REST','S1')
        self.mutate=lambda:(self.path/'six-intent-01.json').unlink()
        self.unresolved()

    def test_final_lost_role_refused(self):
        self.decline_at=('REST','S1')
        self.mutate=lambda:(self.path/'child-role-Direct-S1.json').unlink()
        self.unresolved()

    def test_final_expiry_refused(self):
        def mutate():
            start=self.c.read_start(self.path)
            p=patch.object(self.l.time,'time',return_value=start['expires_epoch']+1)
            p.start();self.addCleanup(p.stop)
        self.mutate=mutate
        self.unresolved()

    def test_final_predecessor_lock_busy_refused(self):
        import fcntl
        import os
        def mutate():
            fd=self.c.open_private(self.h.path/'private/exec-state/owner.lock',os.O_RDWR)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.addCleanup(os.close,fd)
        self.mutate=mutate
        self.unresolved()

    def test_known_stop_then_ordinary_successor_with_empty_archive(self):
        self.assertEqual(self.assert_known(0),({},{}))
        self.decline_at=None
        self.assertEqual(self.b.execute('r3'),'COMPLETED')
        r3=self.h.coord/'runs/r3'
        self.assertEqual(list((r3/'prior-generated').iterdir()),[])
        rec,outputs,sample=self.l.history(self.h.coord,{},return_h1=True)
        self.assertEqual(set(rec),{'r1','r2','r3'})
        self.assertEqual(set(outputs),{'go-project/bin/app'})
        self.assertIsNone(sample)
        self.assertTrue((r3/'six-intent-18.json').exists())
        self.assertIn('six-intent-18.json',self.c.read(r3/'run-proof.json')['raw']['files'])

    def test_known_stop_then_ordinary_successor_archives_same_inode(self):
        self.decline_at=('SIX-to-MIXED','S1')
        _,sample=self.assert_known(18)
        self.decline_at=None
        self.assertEqual(self.b.execute('r3'),'COMPLETED')
        r3=self.h.coord/'runs/r3'
        archive=self.l.h1_archive_sample(r3,self.l.original_preflight(r3,self.c.read_start(r3)))
        self.assertEqual(archive,sample)
        self.l.history(self.h.coord,{})

    def test_new_normal_ordinary_nonzero_keeps_original_failure_oracle(self):
        self.decline_at=None
        self.client.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.execute(),'FAILED')
        proof=self.c.read(self.path/'run-proof.json')['raw']
        self.assertEqual(proof['terminal'],'FAILED')
        self.assertIn('six-intent-03.json',proof['files'])
        self.assertIn('six-diagnostic.json',proof['files'])
        self.l.history(self.h.coord,{})

    def test_sealed_stop_missing_terminal_uses_existing_reconciliation(self):
        c,l=self.c,self.l
        finish=c.Run.finish
        def interrupted(run,terminal,evidence):
            if terminal==l.STOP_KIND:raise OSError('inert terminal write interruption after seal')
            return finish(run,terminal,evidence)
        with patch.object(c.Run,'finish',interrupted),self.assertRaises(OSError):self.execute()
        self.assertTrue((self.path/'run-proof.json').exists())
        self.assertFalse((self.path/'terminal.json').exists())
        self.assertEqual(l.reconcile_prior(self.a,'r2'),'ORIGINAL_SEALED_KNOWN_OUTCOME')
        self.assertFalse((self.path/'terminal.json').exists())
        rec,outputs,sample=l.history(self.h.coord,{},return_h1=True)
        self.assertEqual(set(rec),{'r1','r2'});self.assertEqual((outputs,sample),({},{}))


    def test_invalid_after18_action_never_enters_mixed(self):
        self.decline_at=None
        def decline(route,case):
            if route=='SIX-to-MIXED':
                raise six.AdmissionDeclined('NON_CONTINUE')
            self.client.admit(route,case)
        self.b.six['operator_admission']=decline
        with self.assertRaises(ValueError):
            self.execute()
        self.assertFalse((self.path/'mixed-entry.json').exists())
        self.assertFalse((self.path/'run-proof.json').exists())
        self.assertEqual(self.final_notes,0)

    def test_nested_inflight_exception_diagnostic_does_not_qualify(self):
        self.decline_at=None
        def lose(service,case):
            raise ExceptionGroup('SENSITIVE OUTER',[RuntimeError('SENSITIVE URL'),
                ExceptionGroup('SENSITIVE INNER',[ValueError('SENSITIVE TOKEN')])])
        self.client.o1_launch=lose
        self.assertEqual(self.execute(),'UNKNOWN')
        raw=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'REQUEST_IN_FLIGHT')
        self.assertEqual(raw['categories'],['RuntimeError','ValueError'])
        self.assertNotIn('SENSITIVE',json.dumps(raw))
        self.assertTrue((self.path/'six-intent-01.json').exists())
        self.assertFalse((self.path/'six-stop.json').exists())
        self.assertFalse((self.path/'run-proof.json').exists())

    def test_service_close_failure_after_decline_does_not_qualify(self):
        self.client.close_failure=True
        with self.assertRaises(RuntimeError):
            self.execute()
        raw=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'PHASE_CLOSE')
        self.assertFalse((self.path/'run-proof.json').exists())
        self.assertFalse((self.path/'mixed-entry.json').exists())
        self.assertEqual(self.final_notes,0)

    def test_extra_intent_during_final_note_refused(self):
        self.mutate=lambda:self.c.save(self.path/'six-intent-99.json',{'inert':'unexpected'})
        self.unresolved()


    def test_existing_six_stop_cannot_be_used_for_mixed_entry(self):
        self.decline_at=None
        def incorrect_continue(control,oracle):
            oracle['record_before_mixed_stop'](control)
            return True
        self.b.before_mixed_checkpoint=incorrect_continue
        with self.assertRaises((ValueError,RuntimeError)):
            self.execute()
        self.assertTrue((self.path/'six-stop.json').exists())
        self.assertFalse((self.path/'mixed-entry.json').exists())
        self.assertFalse((self.path/'run-proof.json').exists())

    def test_mixed_first_gate_decline_is_unknown_and_diagnostic_only(self):
        self.decline_at=None
        def decline(route,case):
            if route=='MIXED':
                raise six.AdmissionDeclined('EOF')
            self.client.admit(route,case)
        self.b.six['operator_admission']=decline
        self.assertEqual(self.execute(),'UNKNOWN')
        c=self.c
        self.assertFalse((self.path/'mixed-start.json').exists())
        self.assertFalse((self.path/'run-proof.json').exists())
        self.assertFalse((self.path/'six-stop.json').exists())
        raw=c.read(self.path/'mixed-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'ADMISSION')
        self.assertEqual(raw['terminal_sha256'],c.digest(c.read(self.path/'mixed-terminal.json')))
        self.assertFalse((self.path/'mixed-native-s1.json').exists())

    def test_nested_receipt_role_failure_is_not_qualified_progress(self):
        self.decline_at=None
        original=self.c.Run.record_child_roles
        def fail(control,name,raw):
            if name=='Direct-S1.json':
                raise ExceptionGroup('SENSITIVE group',[ValueError('SENSITIVE role'),TimeoutError('SENSITIVE timeout')])
            return original(control,name,raw)
        with patch.object(self.c.Run,'record_child_roles',fail):
            self.assertEqual(self.execute(),'UNKNOWN')
        raw=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'RECEIPT_ROLE_QUALIFICATION')
        self.assertEqual(raw['categories'],['ValueError','TimeoutError'])
        self.assertEqual(raw['last_verified_six_row'],0)
        self.assertNotIn('SENSITIVE',json.dumps(raw))
        self.assertFalse((self.path/'six-intent-02.json').exists())

    def test_nested_cleanup_exception_retains_unknown(self):
        def decline(route,case):
            def fail_close():
                raise ExceptionGroup('SENSITIVE group',[RuntimeError('SENSITIVE close'),ValueError('SENSITIVE value')])
            self.client.services[-1].close=fail_close
            raise six.AdmissionDeclined('STOP')
        with patch.object(six,'operator_admission',decline),self.assertRaises(ExceptionGroup):
            self.execute()
        raw=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'PHASE_CLOSE')
        self.assertEqual(raw['categories'],['RuntimeError','ValueError'])
        self.assertNotIn('SENSITIVE',json.dumps(raw))
        self.assertFalse((self.path/'run-proof.json').exists())

    def test_nested_sdk_initialize_failure_is_positive_pre_first_only(self):
        self.decline_at=None
        async def fail(session):
            raise ExceptionGroup('SENSITIVE outer',[RuntimeError('SENSITIVE cause'),
                ExceptionGroup('SENSITIVE inner',[ValueError('SENSITIVE detail')])])
        with patch.object(sys.modules['mcp.client.session'].ClientSession,'initialize',fail):
            self.assertEqual(self.assert_known(0),({},{}))
        raw=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(raw['stage'],'MCP_INITIALIZE')
        self.assertEqual(raw['categories'],['RuntimeError','ValueError'])
        self.assertNotIn('SENSITIVE',json.dumps(raw))
        self.assertFalse((self.path/'six-intent-01.json').exists())

    def test_diagnostic_write_failure_cannot_qualify_pre_first_stop(self):
        self.decline_at=None;self.client.bad_status=True
        original=self.c.save
        def fail(path,value):
            if path.name=='six-diagnostic.json':
                raise OSError('inert diagnostic write failure')
            return original(path,value)
        with patch.object(self.c,'save',fail),self.assertRaises(OSError):
            self.execute()
        self.assertTrue((self.path/'client-terminal.json').exists())
        self.assertTrue(self.client.services[-1].closed)
        for name in ('run-proof.json','post-effects.json','terminal.json','mixed-entry.json'):
            self.assertFalse((self.path/name).exists())
        self.assertEqual(self.final_notes,0)

    def test_new_normal_mixed_nonzero_keeps_original_failure_oracle(self):
        self.decline_at=None
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.execute(),'FAILED')
        proof=self.c.read(self.path/'run-proof.json')['raw']
        self.assertEqual(proof['terminal'],'FAILED')
        self.assertFalse((self.path/'six-stop.json').exists())
        self.assertFalse((self.path/'mixed-after-git.json').exists())
        self.l.history(self.h.coord,{})


    def inject_direct_output(self,relative):
        from repeatable_dev_fixtures import write_new
        target=self.h.root/'workspace'/relative
        original=self.b.after_stop
        def after_stop(control):
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            write_new(target,b'inert stable generated output')
            return original(control)
        self.b.after_stop=after_stop
        return target

    def assert_uninvoked_compileall_denied(self,decline,count):
        self.decline_at=decline
        rel='py-direct/src/__pycache__/example.'+self.b.runtime[0]+'.pyc'
        target=self.inject_direct_output(rel)
        with self.assertRaises(ValueError):
            self.execute()
        self.assertTrue(target.is_file())
        self.assertEqual(self.c.read(self.path/'six-stop.json')['raw']['count'],count)
        self.assertEqual(self.c.read(self.path/'client-terminal.json')['raw']['observed_success_count'],count)
        self.assertEqual(self.final_notes,0)
        for name in ('post-effects.json','run-proof.json','terminal.json','mixed-entry.json'):
            self.assertFalse((self.path/name).exists(),name)
        self.assertNotIn('SEALED',self.c.ledger_inventory(self.h.coord)['r2'])

    def test_source_compileall_output_before_s2_at_one_refused(self):
        self.assert_uninvoked_compileall_denied(('REST','S1'),1)

    def test_source_compileall_output_before_s2_at_three_refused(self):
        self.assert_uninvoked_compileall_denied(('Direct','S2'),3)

    def test_source_compileall_output_after_first_s2_allowed(self):
        self.decline_at=('REST','S2')
        rel='py-direct/src/__pycache__/example.'+self.b.runtime[0]+'.pyc'
        self.inject_direct_output(rel)
        outputs,sample=self.assert_known(4)
        self.assertIn(rel,outputs)
        self.assertEqual(outputs[rel],sample[rel]['bytes'])

    def test_s1_pytest_cache_before_s2_allowed(self):
        self.decline_at=('REST','S1')
        rel='py-direct/.pytest_cache/v/cache/nodeids'
        self.inject_direct_output(rel)
        outputs,sample=self.assert_known(1)
        self.assertEqual(outputs[rel],sample[rel]['bytes'])

    @contextlib.contextmanager
    def actual_inert_listener(self,failure=None,early=False):
        # Real Python Thread, inert target and no socket/SDK/product operation.
        import threading,time
        server_type=sys.modules['uvicorn'].Server
        seen=[]
        def serve(server,**kwargs):
            seen.append('entered')
            if early:
                raise failure()
            try:
                server.start_lifespan()
                server.started=True
                while not server.should_exit:
                    time.sleep(0.001)
                seen.append('shutdown')
                if failure is not None:
                    raise failure()
                server.finish_lifespan()
                seen.append('normal_return')
            finally:
                server.abort_lifespan()
        stderr=io.StringIO()
        with patch.object(six,'threading',threading),patch.object(server_type,'run',serve),contextlib.redirect_stderr(stderr):
            yield seen,stderr

    def assert_listener_failure(self,failure,count,decline,expected_categories,early=False):
        self.decline_at=decline
        with self.actual_inert_listener(failure,early) as (seen,stderr):
            result=self.execute()
        self.assertEqual(result,'UNKNOWN')
        self.assertIn('entered',seen)
        self.assertNotIn('normal_return',seen)
        self.assertNotIn('SENSITIVE',stderr.getvalue())
        raw=self.c.read(self.path/'client-terminal.json')['raw']
        self.assertEqual(raw['terminal'],'UNKNOWN')
        self.assertEqual(raw['observed_success_count'],count)
        diag=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(diag['stage'],'LISTENER_READY' if early else 'PHASE_CLOSE')
        self.assertEqual(diag['categories'],expected_categories)
        self.assertNotIn('SENSITIVE',json.dumps(diag))
        self.assertEqual(diag['last_verified_six_row'],count)
        self.assertEqual(diag['terminal_sha256'],self.c.digest(self.c.read(self.path/'client-terminal.json')))
        self.assertEqual(self.final_notes,0)
        for name in ('post-effects.json','run-proof.json','mixed-entry.json'):
            self.assertFalse((self.path/name).exists(),name)
        self.assertEqual(self.c.read(self.path/'terminal.json')['terminal'],'UNKNOWN')
        self.assertNotIn('SEALED',self.c.ledger_inventory(self.h.coord)['r2'])

    def test_real_listener_nested_failure_on_zero_stop_refuses_seal(self):
        self.assert_listener_failure(lambda:ExceptionGroup('SENSITIVE listener',
            [RuntimeError('SENSITIVE one'),ValueError('SENSITIVE two')]),0,('Direct','S1'),['RuntimeError','ValueError'])

    def test_real_listener_failure_after18_refuses_stop(self):
        self.assert_listener_failure(lambda:RuntimeError('SENSITIVE close'),18,('SIX-to-MIXED','S1'),['RuntimeError'])

    def test_real_listener_failure_after18_refuses_mixed(self):
        self.assert_listener_failure(lambda:RuntimeError('SENSITIVE close'),18,None,['RuntimeError'])

    def test_real_listener_ordinary_nonzero_close_failure_unknown(self):
        self.client.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assert_listener_failure(lambda:RuntimeError('SENSITIVE close'),2,None,['RuntimeError'])

    def test_real_listener_start_failure_is_sanitized_unknown(self):
        self.assert_listener_failure(lambda:RuntimeError('SENSITIVE startup'),0,None,['RuntimeError'],early=True)

    def test_real_listener_normal_close_allows_known_stop(self):
        with self.actual_inert_listener() as (seen,stderr):
            self.assertEqual(self.assert_known(0),({},{}))
        self.assertEqual(seen,['entered','shutdown','normal_return'])
        self.assertEqual(stderr.getvalue(),'')


    def assert_lifespan_failure(self,fault,count,decline):
        self.client.lifespan_fault=fault
        self.calls_before_lifespan_fault=len(self.client.calls)
        self.decline_at=decline
        with self.actual_inert_listener() as (seen,stderr):
            result=self.execute()
        self.assertEqual(seen,['entered','shutdown','normal_return'])
        self.assertEqual(result,'UNKNOWN')
        raw=self.c.read(self.path/'client-terminal.json')['raw']
        self.assertTrue(raw['listener_stopped'])
        self.assertFalse(raw['listener_completed'])
        self.assertEqual(raw['terminal'],'UNKNOWN')
        self.assertEqual(raw['observed_success_count'],count)
        diag=self.c.read(self.path/'six-diagnostic.json')['raw']
        self.assertEqual(diag['stage'],'PHASE_CLOSE')
        self.assertEqual(diag['terminal_sha256'],self.c.digest(self.c.read(self.path/'client-terminal.json')))
        self.assertNotIn('SENSITIVE',json.dumps(diag))
        self.assertNotIn('SENSITIVE',stderr.getvalue())
        self.assertEqual(self.final_notes,0)
        self.assertNotIn('SEALED',self.c.ledger_inventory(self.h.coord)['r2'])
        for name in ('post-effects.json','run-proof.json','mixed-entry.json'):
            self.assertFalse((self.path/name).exists(),name)
        self.assertEqual(self.c.read(self.path/'terminal.json')['terminal'],'UNKNOWN')

    def test_lifespan_shutdown_failed_normal_return_zero_stop_unknown(self):
        self.assert_lifespan_failure('shutdown_failed',0,('Direct','S1'))

    def test_lifespan_internal_error_normal_return_after18_no_mixed(self):
        self.assert_lifespan_failure('error_occurred',18,None)

    def test_lifespan_shutdown_failed_ordinary_nonzero_unknown(self):
        self.client.failure=('MCP','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assert_lifespan_failure('shutdown_failed',2,None)

    def test_lifespan_missing_status_after18_stop_unknown(self):
        self.assert_lifespan_failure('unavailable',18,('SIX-to-MIXED','S1'))

    def test_lifespan_event_without_shutdown_complete_unknown(self):
        self.assert_lifespan_failure('missing_shutdown_ack',0,('Direct','S1'))

    def test_lifespan_ack_without_application_return_unknown(self):
        self.assert_lifespan_failure('missing_return',0,('Direct','S1'))

    def test_lifespan_startup_failed_despite_ready_flag_no_admission(self):
        self.assert_lifespan_failure('startup_failed',0,None)
        self.assertFalse(any(x[0]=='exec' for x in self.client.calls[self.calls_before_lifespan_fault:]))

    def test_lifespan_forced_close_not_normal_completion(self):
        self.assert_lifespan_failure('forced',0,('Direct','S1'))

    def test_lifespan_config_preserves_asgi3_and_http_call_shape(self):
        # FIX002-ASGI-INTERFACE: exercise the actual SIX Config argument.
        # Mirror supported Uvicorn auto selection and ASGI2 call adaptation,
        # using only stdlib and the existing inert listener/ASGI seam.
        import inspect
        from test_repeatable_actual_clients import inline
        uvicorn=sys.modules['uvicorn']
        http_multi=sys.modules['gateway.http_multi']
        original_config=uvicorn.Config
        original_factory=http_multi.create_multi_app
        selected=[]
        configured=[]
        forwarded=[]
        sent=[]

        class OriginalASGI3:
            def __init__(self, app):
                self.app=app
            async def __call__(self, scope, receive, send):
                if scope['type']=='lifespan':
                    return await self.app(scope,receive,send)
                forwarded.append((scope,receive,send))
                self_request=await receive()
                await send({'type':'http.response.start','status':200,'headers':[]})
                await send({'type':'http.response.body','body':self_request['body']})

        def factory(*args,**kwargs):
            return OriginalASGI3(original_factory(*args,**kwargs))

        def config(app,**kwargs):
            cfg=original_config(app,**kwargs)
            interface=kwargs.get('interface','auto')
            if interface=='auto':
                if inspect.isclass(app):
                    use_asgi3=hasattr(app,'__await__')
                elif inspect.isfunction(app):
                    use_asgi3=inspect.iscoroutinefunction(app)
                else:
                    use_asgi3=inspect.iscoroutinefunction(app.__call__)
                interface='asgi3' if use_asgi3 else 'asgi2'
            selected.append(interface)
            if interface=='asgi2':
                async def adapted(scope,receive,send):
                    await app(scope)(receive,send)
                cfg.app=adapted
            configured.append(cfg.app)
            return cfg

        self.decline_at=('SIX-to-MIXED','S1')
        with patch.object(uvicorn,'Config',config),patch.object(http_multi,'create_multi_app',factory):
            with self.actual_inert_listener() as (seen,stderr):
                result=self.execute()
        self.assertEqual(selected,['asgi3'])
        self.assertEqual(result,self.l.STOP_KIND)
        self.assertEqual(seen,['entered','shutdown','normal_return'])
        raw=self.c.read(self.path/'client-terminal.json')['raw']
        self.assertTrue(raw['listener_completed'])
        self.assertTrue(raw['context_exit_ok'])
        self.assertTrue(raw['service_closed'])
        self.assertEqual(raw['observed_success_count'],18)
        self.assertEqual(self.c.read(self.path/'terminal.json')['terminal'],self.l.STOP_KIND)
        self.assertFalse((self.path/'mixed-entry.json').exists())
        self.assertEqual(stderr.getvalue(),'')

        # Exercise the same configured wrapper's non-lifespan forwarding.
        scope={'type':'http','path':'/info'}
        async def receive():
            return {'type':'http.request','body':b'inert','more_body':False}
        async def send(message):
            sent.append(message)
        inline(configured[0](scope,receive,send))
        self.assertEqual(len(forwarded),1)
        self.assertIs(forwarded[0][0],scope)
        self.assertIs(forwarded[0][1],receive)
        self.assertIs(forwarded[0][2],send)
        self.assertEqual(sent,[{'type':'http.response.start','status':200,'headers':[]},
                               {'type':'http.response.body','body':b'inert'}])
