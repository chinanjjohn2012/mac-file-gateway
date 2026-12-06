"""Focused RED/GREEN on the real admission callback with inert clients/tools.
All modifications are to disposable synthetic test directories only.
"""
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

import test_repeatable_phase_history as phase
import test_rev15_fix_inputs as inputs
import test_repeatable_local as old
import repeatable_dev_local as l


class ActiveMixedTests(unittest.TestCase):
    def run_drift(self, mutation, route='MIXED-native'):
        h=phase.HistoryTests('test_two_actual_client_flows_with_real_history')
        h.setUp()
        try:
            client=h.client
            def admit(actual_route, case):
                client.admit(actual_route,case)
                if actual_route==route:
                    root=client.run_path()/'mixed/workspace'
                    mutation(root)
            with patch.dict(h.b.six,{'operator_admission':admit}):
                self.assertEqual(h.b.execute(),'UNKNOWN')
            if route=='MIXED-native':
                self.assertNotIn(('exec','MIXED','S1'),client.calls)
                self.assertFalse((client.run_path()/'mixed-native-s1.json').exists())
            else:
                self.assertFalse((client.run_path()/'mixed-after-git.json').exists())
        finally:
            h.doCleanups()

    def test_changed_and_added_mixed_inputs_stop_before_s1(self):
        for name in ('test_fixture.py','test_native_overlap.py','src/example.py',
                     'expected-venv.json','conftest.py','pytest.ini','test_unexpected.py'):
            with self.subTest(name=name):
                self.run_drift(lambda root: old.put(root/'py-direct'/name,b'inert drift\n'))

    def test_missing_and_redirected_input_stop_before_s1(self):
        def missing(root):
            (root/'py-direct/test_fixture.py').unlink()
        def redirect(root):
            p=root/'py-direct/src/example.py'
            raw=p.read_bytes();p.unlink()
            target=old.put(root.parent/'redirected-source.py',raw)
            p.symlink_to(target)
        def replace_dir(root):
            p=root/'py-direct/src'; held=root.parent/'held-src'
            p.rename(held);shutil.copytree(held,p)
        for name,mutation in [('missing',missing),('redirect',redirect),('same-shaped-directory-replacement',replace_dir)]:
            with self.subTest(name=name):self.run_drift(mutation)

    def test_after_confirmation_fixed_input_drift_stops_before_after_group(self):
        self.run_drift(lambda root: old.put(root/'py-direct/test_fixture.py',b'late inert drift\n'),route='MIXED-after')


class PipenvContextTests(unittest.TestCase):
    def test_nonvenv_shebang_with_unbound_user_site_refuses(self):
        b=inputs.SelectedInputTests('test_known_pinned_startup')
        b.setUp()
        try:
            interpreter=old.put(b.b.root/'ordinary-python/bin/python',b'synthetic interpreter',0o700)
            raw=('#!'+str(interpreter)+'\n').encode()
            old.put(b.paths['pipenv'],raw,0o700)
            b.inputs['pins']['pipenv']['sha256']=old.sha(raw)
            b.inputs['pins']['pipenv_interpreter']={'path':str(interpreter),'resolved':str(interpreter),'sha256':old.sha(interpreter.read_bytes())}
            b.inputs['startup'][str(b.paths['pipenv'].parent)]={}
            for relative in ('Library/Python/3.13/lib/python/site-packages',' .local/lib/python3.13/site-packages'.strip()):
                old.put(b.home/relative/'unlisted.pth',b'# synthetic user-site hook\n')
            with self.assertRaises(ValueError):b.verify()
        finally:b.doCleanups()

if __name__=='__main__':unittest.main(verbosity=2)
