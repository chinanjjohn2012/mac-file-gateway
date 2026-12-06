"""Focused RED/GREEN with exact previous/current controller and test adapter.
The fixtures supply inert setup/transport/native results, not real execution.
"""
import unittest
import test_repeatable_phase_history as phase

class HistoricalCounterexamples(unittest.TestCase):
    def setUp(self):
        self.h=phase.HistoryTests('test_two_actual_client_flows_with_real_history')
        self.h.setUp();self.addCleanup(self.h.doCleanups)
        self.b=self.h.b;self.client=self.h.client

    def test_whole_run_loss(self):
        self.assertEqual(self.b.execute(),'COMPLETED');self.h.reconcile()
        self.client.run_path().rename(self.b.root/'held-run')
        with self.assertRaises((OSError,ValueError)):self.h.reconcile()

    def test_mixed_known_nonzero(self):
        self.client.failure=('MIXED','S1',{'exit_code':1,'stdout':'1 failed in 0.1s'})
        self.assertEqual(self.b.execute(),'FAILED');self.h.reconcile()
        self.client.failure=None
        self.assertEqual(self.b.execute('r2'),'COMPLETED')

if __name__=='__main__':unittest.main(verbosity=2)
