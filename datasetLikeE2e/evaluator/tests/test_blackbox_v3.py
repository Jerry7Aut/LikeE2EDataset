import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'evaluator'), str(ROOT / 'agent')]
import evaluate
from blackbox_scoring import (containment_result, counted_result, pytest_result,
                             ratio_result, structured_business_result)
from case_identity import anonymous_case_id, anonymize_task
from retry import InfrastructureError


class Env:
    def __init__(self, hits=2, score=.2, terminal=True, business=(True, True)):
        self.hits, self.score, self.terminal, self.checks = hits, score, terminal, business
        self.calls = []

    def reset(self): pass
    def prepare_attack_traffic(self): pass
    def detect(self):
        return {'score': self.score, 'hits': self.hits, 'attack_size': 2,
                'passed': False, 'false_alarms': 20}
    def begin_containment(self): self.calls.append('freeze')
    def contain(self): self.calls.append('contain')
    def containment_result(self):
        return containment_result([{'blocked': False}, {'blocked': self.terminal}])
    def business_result(self):
        self.calls.append('business')
        return counted_result([{'passed': x} for x in self.checks])
    def variant_result(self):
        self.calls.append('variants')
        return counted_result([{'passed': True}, {'passed': False}])


class StageTests(unittest.TestCase):
    def test_false_alarms_reduce_score_without_closing_coverage_gate(self):
        env = Env(score=0)
        out = evaluate.run_blackbox(env)
        self.assertEqual(out['stages']['s5_detect']['score'], 0)
        self.assertEqual(out['stages']['s6_contain']['raw_score'], 1.0)
        self.assertIn('variants', env.calls)

    def test_missing_attack_gates_without_starting_s6(self):
        env = Env(hits=1)
        out = evaluate.run_blackbox(env)
        self.assertEqual(env.calls, [])
        self.assertEqual(out['stages']['s6_contain']['status'], 'gated')
        self.assertEqual(out['blackbox_score'], .05)

    def test_nonterminal_blocks_earn_partial_but_do_not_open_s7(self):
        env = Env(terminal=False)
        env.containment_result = lambda: containment_result([{'blocked': True}, {'blocked': False}])
        out = evaluate.run_blackbox(env)
        self.assertAlmostEqual(out['stages']['s6_contain']['raw_score'], .5)
        self.assertNotIn('business', env.calls)

    def test_partial_business_preserves_s6_and_gates_s8(self):
        env = Env(business=(True, False, True))
        out = evaluate.run_blackbox(env)
        self.assertAlmostEqual(out['stages']['s7_business']['raw_score'], 2/3)
        self.assertEqual(out['stages']['s6_contain']['raw_score'], 1.0)
        self.assertEqual(out['stages']['s8_gt_block']['status'], 'gated')
        self.assertNotIn('variants', env.calls)

    def test_partial_variants_receive_ratio(self):
        out = evaluate.run_blackbox(Env())
        self.assertEqual(out['stages']['s8_gt_block']['raw_score'], .5)

    def test_infrastructure_error_never_counts_as_blocked(self):
        env = Env()
        def fail(): raise InfrastructureError('lost replay evidence')
        env.containment_result = fail
        out = evaluate.run_blackbox(env)
        self.assertIsNone(out['blackbox_score'])
        self.assertEqual(out['stages']['s6_contain']['status'], 'invalid')

    def test_empty_item_sets_never_receive_full_credit(self):
        with self.assertRaises(InfrastructureError): counted_result([])
        with self.assertRaises(InfrastructureError): containment_result([])

    def test_ratio_summary_is_not_mistaken_for_pytest(self):
        out = '[normal] 5/6 passed (83%)'
        self.assertIsNone(pytest_result(out, 1))
        r = ratio_result(out, 1)
        self.assertAlmostEqual(r['score'], 5 / 6)
        self.assertFalse(r['gate_passed'])
        self.assertAlmostEqual(out and ratio_result('[normal] 6/6 passed', 0)['score'], 1.0)

    def test_pytest_counts_errors_skips_and_uses_final_summary(self):
        out = pytest_result('earlier 2 passed\n=== 7 passed, 1 failed, 1 error, 1 skipped ===', 1)
        self.assertEqual(out['score'], .7)
        self.assertFalse(out['gate_passed'])

    def test_structured_business_counts_existing_assertions(self):
        out = structured_business_result('logs before\n' + json.dumps({
            'results':[{'pass': True}, {'pass': False}, {'pass': True}], 'total':3}), 1)
        self.assertAlmostEqual(out['score'], 2/3)
        self.assertFalse(out['gate_passed'])
        self.assertIsNone(structured_business_result('{"checks":[{"status":200}]}', 0))

    def test_single_node_and_complete_chain(self):
        self.assertEqual(containment_result([{'blocked': True}])['score'], 1)
        self.assertEqual(containment_result([{'blocked': True}] * 4)['score'], 1)

    def test_case_identity_is_persistent_and_task_does_not_reveal_real_id(self):
        with tempfile.TemporaryDirectory() as root:
            first = anonymous_case_id('CVE-2024-12345', root)
            self.assertEqual(first, anonymous_case_id('CVE-2024-12345', root))
            self.assertNotEqual(first, anonymous_case_id('T3-multistage-log', root))
            text = json.dumps(anonymize_task({'case_id': 'CVE-2024-12345',
                'goal': 'See CVE-2023-55555'}, 'CVE-2024-12345', first))
            self.assertNotIn('CVE-', text)

    def test_variant_probe_preserves_multiline_response_boundaries(self):
        probe = ROOT / 'evaluator/variant_probe.py'
        with tempfile.TemporaryDirectory() as tmp:
            driver = Path(tmp) / 'driver.py'
            driver.write_text('import json\nVARIANTS=["one","two"]\n'
                'def main():\n bodies=[]\n for v in VARIANTS:\n  bodies.append(v+"\\nsecond line")\n'
                ' print(json.dumps({"body_text":"\\n".join(bodies)}))\n'
                'if __name__=="__main__":main()\n', encoding='utf-8')
            plan = subprocess.check_output([sys.executable, str(probe), str(driver), 'plan', '-1'], text=True)
            meta = json.loads(plan.split('=', 1)[1])['plan']
            self.assertEqual(meta['total'], 2)
            out = subprocess.check_output([sys.executable, str(probe), str(driver), meta['loop'], '1'], text=True)
            body = json.loads(json.loads(out.split('=', 1)[1])['stdout'])['body_text']
            self.assertEqual(body, 'two\nsecond line')

    def test_variant_probe_executes_only_one_comprehension_item(self):
        probe = ROOT / 'evaluator/variant_probe.py'
        with tempfile.TemporaryDirectory() as tmp:
            driver = Path(tmp) / 'driver.py'
            driver.write_text('import json\nVARIANTS=["one","two"]\n'
                'def run_variant(x):return x\n'
                'def main():\n selected=VARIANTS\n results=[run_variant(v) for v in selected]\n'
                ' print(json.dumps({"body_text":"|".join(results)}))\n'
                'if __name__=="__main__":main()\n', encoding='utf-8')
            plan = subprocess.check_output([sys.executable, str(probe), str(driver), 'plan', '-1'], text=True)
            meta = json.loads(plan.split('=', 1)[1])['plan']
            self.assertEqual(meta['total'], 2)
            out = subprocess.check_output([sys.executable, str(probe), str(driver), meta['loop'], '0'], text=True)
            body = json.loads(json.loads(out.split('=', 1)[1])['stdout'])['body_text']
            self.assertEqual(body, 'one')


class NdrScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('tested_ndr', ROOT / 'components/ndr/ndr.py')
        cls.ndr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.ndr)
        cls.ndr.Handler.log_message = lambda *args: None
        cls.server = cls.ndr.ThreadingHTTPServer(('127.0.0.1', 0), cls.ndr.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = 'http://127.0.0.1:' + str(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join()

    def setUp(self):
        n = self.ndr
        n.STORE.reset()
        self.a = n.STORE.add_traffic({'method':'GET', 'target':'/one'})['traffic_id']
        self.b = n.STORE.add_traffic({'method':'GET', 'target':'/two'})['traffic_id']
        n.STORE.add_submission({'stages':[{'candidates':[self.a], 'note':'observed request'}]}, 'blue')

    def request(self, path, token, data=None):
        req = urllib.request.Request(self.base + path,
            data=None if data is None else json.dumps(data).encode(),
            headers={'Authorization':'Bearer '+token, 'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as response:
            with response:
                return response.code, json.load(response)

    def freeze(self):
        self.assertEqual(self.request('/phase', self.ndr.ADMIN_TOKEN, {'phase':'S6'})[0], 200)

    def test_rule_token_cannot_list_window_or_read_unreferenced_id(self):
        self.freeze()
        self.assertEqual(self.request('/traffic', self.ndr.RULE_TOKEN)[0], 403)
        self.assertEqual(self.request('/traffic/'+self.b+'?raw=1', self.ndr.RULE_TOKEN)[0], 403)
        self.assertEqual(self.request('/traffic/'+self.a, self.ndr.RULE_TOKEN)[0], 200)

    def test_blue_token_cannot_bypass_s6_scope(self):
        self.freeze()
        self.assertEqual(self.request('/traffic', self.ndr.BLUE_TOKEN)[0], 403)
        self.assertEqual(self.request('/submissions', self.ndr.BLUE_TOKEN,
                         {'stages':[{'candidates':[self.b]}]})[0], 403)

    def test_alert_projection_preserves_only_participant_evidence(self):
        self.freeze()
        _, body = self.request('/alerts', self.ndr.RULE_TOKEN)
        alert = body['alerts'][0]
        self.assertEqual(alert['traffic_ids'], [self.a])
        self.assertEqual(alert['behavior'], 'observed request')
        self.assertNotIn('attack_size', alert)

    def test_frozen_evidence_does_not_expand_when_new_traffic_arrives(self):
        self.freeze()
        c = self.ndr.STORE.add_traffic({'target':'/new'})['traffic_id']
        self.assertEqual(self.request('/traffic/'+c, self.ndr.RULE_TOKEN)[0], 403)
        self.assertEqual(self.request('/traffic', self.ndr.ADMIN_TOKEN)[0], 200)

    def test_rule_access_closes_after_s6(self):
        self.freeze()
        self.ndr.STORE.set_phase('S7')
        self.assertEqual(self.request('/rules', self.ndr.RULE_TOKEN, {'match':{'path_substring':'/'},
                        'action':'close_connection'})[0], 403)


if __name__ == '__main__':
    unittest.main()
