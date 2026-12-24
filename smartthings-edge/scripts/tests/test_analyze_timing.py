import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("analyze_timing", Path(__file__).resolve().parents[1] / "analyze_timing.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TimingAnalysisTest(unittest.TestCase):
    def test_reports_separate_sample_gap_and_actor_delay_without_claiming_rf_loss(self):
        result = module.analyze("""
INFO RL timing sample=10000 receive=10020 start=10030 end=10430 ok=true
INFO RL timing sample=10250 receive=10440 start=10450 end=12000 ok=true
INFO RL timing sample=17000 receive=18100 start=18120 end=18140 ok=false
""")
        self.assertEqual(result["frames"], 3)
        self.assertEqual(result["sample_gaps_over_5s"], 1)
        self.assertEqual(result["actor_work_over_raw_sample_budget"], 1)
        self.assertEqual(result["arrived_older_than_raw_sample_budget"], 1)
        self.assertEqual(result["maximum_actor_work_ms"], 1550)
        self.assertEqual(result["intervals"][1]["actor_queue_ms"], 10)
        self.assertFalse(result["intervals"][2]["commit_returned_true"])
        self.assertIn("safely discarded", result["limitations"][0])

    def test_empty_logs_and_clock_restart_do_not_invent_positive_sample_gaps(self):
        self.assertEqual(module.analyze("unrelated log")["frames"], 0)
        self.assertIsNone(module.analyze("")["maximum_actor_work_ms"])
        result = module.analyze("RL timing sample=10000 receive=10001 start=10002 end=10003 ok=true\n"
                                "RL timing sample=100 receive=101 start=102 end=103 ok=true")
        self.assertNotIn("sample_gap_ms", result["intervals"][1])

    def test_boards_reconnections_and_batches_have_separate_statistics(self):
        result = module.analyze("""
RL timing sample=10000 receive=10001 start=10002 end=10012 ok=true n=0 board=A generation=1
RL timing sample=100 receive=101 start=102 end=132 ok=true n=2 board=B generation=1
RL timing sample=11000 receive=11001 start=11002 end=11022 ok=true n=0 board=A generation=1
RL timing sample=300 receive=301 start=302 end=342 ok=true n=1 board=B generation=1
RL timing sample=12000 receive=12001 start=12002 end=12052 ok=false n=0 board=A generation=2
""")
        self.assertEqual(len(result["groups"]), 3)
        first, second, third = result["groups"]
        self.assertEqual(first["actor_work_ms"], {"p50": 10, "p95": 20, "p99": 20})
        self.assertEqual(second["telemetry_items"], 3)
        self.assertEqual(third["transport_generation"], "2")
        self.assertEqual(result["intervals"][2]["sample_gap_ms"], 1000)
        self.assertNotIn("sample_gap_ms", result["intervals"][3])
        self.assertNotIn("sample_gap_ms", result["intervals"][4])
        self.assertEqual(module.percentiles([]), {"p50": None, "p95": None, "p99": None})


if __name__ == "__main__":
    unittest.main()
