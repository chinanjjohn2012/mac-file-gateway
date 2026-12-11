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
