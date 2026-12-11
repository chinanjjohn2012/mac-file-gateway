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
        self.check()
        # Test-only same-byte replacement; never actual original history.
        old=witness.with_name('old-inode');witness.rename(old);self.c.save(witness,raw)
        with self.assertRaises(ValueError):self.check()
