"""Fast synthetic checks only: no compiler, signing, prover or verifier processes."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit_auth_extension import expected_steps, validate_coverage, validate_log
from auth_bench import ROOT
from render_auth_extension import render, report_text
from summarize import spans


class ExtensionHelperTests(unittest.TestCase):
    def test_exact_twelve_pairs_and_order(self):
        metadata = {'proof_batches': [128], 'warmups': 1, 'repeats': 5}
        keys = ('step', 'batch', 'scheme', 'repeat', 'sample_kind', 'phase')
        rows = [dict(zip(keys, item)) for item in expected_steps(metadata)]
        self.assertEqual(validate_coverage(rows, metadata), 12)
        for bad in (rows[:-1], rows + rows[:1], rows[1:] + rows[:1]):
            with self.assertRaises(ValueError):
                validate_coverage(bad, metadata)

    def example(self, linux=False):
        command = ['cargo', 'openvm', 'prove', 'app', '--proof', '/old/run/sample.app.proof']
        raw = ('$ ' + ' '.join(command) + '\n'
               'INFO app_prove [ 1.25s | 100.00% ]\n'
               'INFO ┝━ prove_segment [ 500ms | 40.00% ] segment: 0\n'
               'INFO ┕━ prove_segment [ 700ms | 56.00% ] segment: 1\n'
               'App proof completed! Writing App proof to /old/run/sample.app.proof\n')
        raw += 'Maximum resident set size (kbytes): 4\n' if linux else '4096 maximum resident set size\n'
        row = {'step': 'sample-prove', 'phase': 'prove', 'command': command,
               'returncode': 0, 'cli_wall_seconds': 1.5, 'peak_rss_bytes': 4096,
               'internal_spans': spans(raw), 'internal_app_prove_seconds': 1.25, 'segments': 2}
        return row, raw

    def test_raw_spans_segments_and_both_rss_units(self):
        for linux in (False, True):
            row, raw = self.example(linux)
            self.assertIn('Linux' if linux else 'macOS', validate_log(row, raw))
            for key, value in [('segments', 3), ('peak_rss_bytes', 4), ('internal_app_prove_seconds', 2.5)]:
                altered = dict(row, **{key: value})
                with self.assertRaises(ValueError):
                    validate_log(altered, raw)
            for old, new in [('segment: 1', 'segment: 0'), ('segment: 1', 'segment: 2'), ('1.25s', '1.50s')]:
                with self.assertRaises(ValueError):
                    validate_log(row, raw.replace(old, new))

    def test_real_historical_log_format(self):
        folder = ROOT / 'results/auth-repeated'
        rows = json.loads((folder / 'measurements.json').read_text())['records']
        for phase in ('prove', 'verify'):
            row = next(r for r in rows if r.get('phase') == phase and r.get('batch') == 8)
            validate_log(row, (folder / row['log']).read_text())

    def test_incomplete_run_cannot_write_report(self):
        with tempfile.TemporaryDirectory(dir=ROOT / 'target', prefix='auth-report-test-') as temp:
            folder = Path(temp)
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                render(folder)
            self.assertEqual(list(folder.iterdir()), [])

    def test_report_labels_cycle_and_coverage_without_real_extension_results(self):
        folder = ROOT / 'results/auth-repeated'
        base = json.loads((folder / 'metadata.json').read_text())
        data = json.loads((folder / 'summary.json').read_text())
        # Synthetic report fixture only: never written to an evidence directory.
        for row in copy.deepcopy(data['rows']):
            if row['batch'] == 8 and row['phase'] in ('prove', 'verify'):
                row['batch'] = 128
                data['rows'].append(row)
        data['ratios'] = [dict(data['ratios'][1], batch=128)]
        metadata = {**base, 'proof_batches': [128]}
        result = {'base': '../auth-repeated', 'proof_commands': 12, 'corpus_unique_entries': 8,
                  'unmeasured_proof_batches': [32], 'retained_proofs_rehashed': 0,
                  'proofs_deleted_after_recorded_verification': 12}
        report = report_text(metadata, base, data, result)
        self.assertIn('cycles the same 8 paired identity/message/signature entries 16 times', report)
        self.assertIn('only batch 32 remains unproved', report)
        self.assertIn('original base report', report)
        self.assertIn('missing bytes cannot be independently rehashed', report)


if __name__ == '__main__':
    unittest.main()
