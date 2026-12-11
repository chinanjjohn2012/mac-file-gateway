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
