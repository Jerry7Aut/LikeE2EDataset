"""Arithmetic, invalid handling, migration and summary protocol regression tests."""
from copy import deepcopy
import math
from pathlib import Path
import sys
import json
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cumulative_scoring import ORDERS, STANDARD, rescore_report, score_track
import evaluate
import summary_report


def track(name, values, statuses=None):
    statuses = statuses or ['ok'] * 4
    stages = {}
    for key, value, status in zip(ORDERS[name], values, statuses):
        disposition = 'zero_filled' if status == 'gated' else 'scored' if status == 'ok' else 'not_scored'
        stages[key] = dict(score=value, status=status, scoring_disposition=disposition,
                           execution_status='executed' if status in ('ok', 'invalid') else 'not_executed')
    return {'stages': stages, name + '_score': sum(values)/4 if None not in values else None,
            'scoring_standard': 'blackbox-v3' if name == 'blackbox' else 'whitebox-legacy'}


def report():
    return dict(schema_version=3, case_id='EXAMPLE', mode='agent',
                whitebox=track('whitebox', [1, 1, 0, 1]),
                blackbox=track('blackbox', [.8, .9, 1, .75]), final_score=.80625)


class CumulativeTests(unittest.TestCase):
    def test_fractional_chain_and_no_input_mutation(self):
        original = track('blackbox', [.8, .9, 1, .75])
        snapshot = deepcopy(original)
        result = score_track(original, 'blackbox')
        self.assertEqual(original, snapshot)
        for actual, expected in zip(result['stages'].values(), [.8, .72, .72, .54]):
            self.assertAlmostEqual(actual['score'], expected)
        self.assertAlmostEqual(result['blackbox_score'], .695)
        self.assertEqual(result['stages']['s6_contain']['raw_score'], .9)
        self.assertEqual(result, score_track(result, 'blackbox'))

    def test_zero_propagates_without_rewriting_execution_evidence(self):
        out = score_track(track('whitebox', [1, 1, 0, 1]), 'whitebox')
        self.assertEqual([x['score'] for x in out['stages'].values()], [1, 1, 0, 0])
        self.assertEqual(out['stages']['s4_gt_fix']['raw_score'], 1)
        self.assertEqual(out['stages']['s4_gt_fix']['status'], 'ok')
        self.assertEqual(out['whitebox_score'], .5)

    def test_invalid_stays_null_even_after_zero(self):
        out = score_track(track('whitebox', [0, None, 0, 0], ['ok', 'invalid', 'gated', 'gated']), 'whitebox')
        self.assertIsNone(out['whitebox_score'])
        self.assertIsNone(out['stages']['s2_fix']['score'])
        self.assertIsNone(out['stages']['s4_gt_fix']['score'])

    def test_gated_zero_is_in_fixed_denominator(self):
        out = score_track(track('blackbox', [.8, 0, 0, 0], ['ok', 'gated', 'gated', 'gated']), 'blackbox')
        self.assertEqual(out['blackbox_score'], .2)

    def test_build_failure_keeps_completed_s1_quarter_credit(self):
        class BuildFails:
            def run_attack(self): return True
            def apply_patch(self): return False
        out = evaluate.run_whitebox(BuildFails())
        self.assertEqual(out['whitebox_score'], .25)
        self.assertEqual([s['score'] for s in out['stages'].values()], [1, 0, 0, 0])
        self.assertEqual(out['stages']['s3_business']['status'], 'gated')

    def test_migration_equal_tracks_and_idempotence(self):
        source = report()
        result = rescore_report(source)
        self.assertAlmostEqual(result['final_score'], .5975)
        self.assertEqual(result['dual_track_score'], result['final_score'])
        self.assertEqual(result['source_scores']['final_score'], source['final_score'])
        self.assertFalse(result['rescoring']['new_instruction_run_equivalent'])
        self.assertEqual(result, rescore_report(result))

    def test_missing_old_protocol_or_evidence_rejected(self):
        for mutation in ('old_schema', 'old_blackbox', 'missing_stage', 'invalid', 'calibration'):
            source = report()
            if mutation == 'old_schema': source['schema_version'] = 2
            elif mutation == 'old_blackbox': source['blackbox']['scoring_standard'] = 'blackbox-v2'
            elif mutation == 'missing_stage': del source['whitebox']['stages']['s2_fix']
            elif mutation == 'invalid': source['whitebox'] = track('whitebox', [1, None, None, None], ['ok', 'invalid', 'not_executed', 'not_executed'])
            else: source['mode'] = 'calibration'
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                rescore_report(source)

    def test_nonfinite_out_of_range_and_boolean_rejected(self):
        for value in (math.nan, math.inf, -.1, 1.1, True):
            source = track('whitebox', [1, 1, 1, 1])
            source['stages']['s2_fix']['score'] = value
            with self.subTest(value=value), self.assertRaises(ValueError): score_track(source, 'whitebox')

    def test_summary_separates_raw_and_cumulative_and_includes_gated_zero(self):
        first = rescore_report(report())
        second = report()
        second['case_id'] = 'SECOND'
        second['blackbox'] = track('blackbox', [1, 0, 0, 0], ['ok', 'gated', 'gated', 'gated'])
        second = rescore_report(second)
        result = summary_report.summarize([first, second])
        stage = result['stages']['s6_contain']
        self.assertEqual(stage['score_mean'], .36)
        self.assertEqual(stage['raw_score_mean'], .45)
        self.assertEqual(result['dataset']['dual_track_cases'], 2)

    def test_whitebox_only_excluded_from_dual_track_total(self):
        source = report()
        source['blackbox'] = {'stages': {}, 'blackbox_score': None, 'not_applicable': True}
        result = rescore_report(source)
        self.assertIsNone(result['dual_track_score'])
        self.assertEqual(result['final_score'], .5)
        summary = summary_report.summarize([result])
        self.assertIsNone(summary['dataset']['total'])
        self.assertEqual(summary['dataset']['whitebox_mean'], .5)

    def test_mixed_scoring_versions_rejected(self):
        with self.assertRaises(ValueError):
            summary_report.summarize([report(), rescore_report(report())])

    def test_schema4_calibration_still_excluded(self):
        source = rescore_report(report())
        source['mode'] = 'calibration'
        with self.assertRaises(ValueError): rescore_report(source)

    def test_audit_array_does_not_crash_report_loader(self):
        test_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(dir=test_root, prefix='cumulative-test-') as root:
            assert Path(root).resolve().parent == test_root
            path = Path(root) / 'migration_audit.json'
            path.write_text(json.dumps([{'status': 'rescored'}]), encoding='utf-8')
            reports, skipped = summary_report.load_reports([str(path)])
            self.assertEqual(reports, [])
            self.assertEqual(len(skipped), 1)


if __name__ == '__main__':
    unittest.main()
