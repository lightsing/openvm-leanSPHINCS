import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from guest_smoke import parse
from outer_prove import spans
class EvidenceTests(unittest.TestCase):
    def test_process_counters_are_not_guest_instructions(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'run.log';p.write_text('Number of instructions executed: 17\nTotal cost: 31\n99 instructions retired\n101 cycles elapsed\n2048 maximum resident set size\n1.25 real 2.50 user 0.10 sys\n')
            r=parse(p);self.assertEqual(r['instructions'],17);self.assertEqual(r['trace_cells'],31)
            self.assertEqual(r['process_instructions_retired'],99);self.assertEqual(r['process_cycles_elapsed'],101);self.assertEqual(r['peak_rss_bytes'],2048)
    def test_spans_separate_proving_and_verifying(self):
        r=spans('\x1b[32m app_prove [ 285s | 99% ]\n verify_app_proof [ 2.1ms | 100% ]')
        self.assertEqual(r,[{'span':'app_prove','seconds':285.0},{'span':'verify_app_proof','seconds':0.0021000000000000003}])
    def test_microsecond_execution_span(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'run';p.write_text('execute_e1 [ 420µs | 100% ]')
            self.assertAlmostEqual(parse(p)['execute_e1_s'],0.000420)
    def test_empty_log_has_no_invented_values(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'empty';p.write_text('');self.assertEqual(parse(p),{})
if __name__=='__main__':unittest.main()
