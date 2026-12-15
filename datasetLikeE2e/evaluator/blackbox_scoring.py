"""Blackbox v3: separate fractional scores from progression gates."""
import json
import math
import re
from retry import InfrastructureError

STANDARD = 'blackbox-v3'


def coverage_gate(detail):
    """False positives affect S5 score, never its full-coverage gate."""
    size = detail.get('attack_size')
    hits = detail.get('hits')
    return isinstance(size, int) and size > 0 and hits == size


def counted_result(items, key='passed'):
    if not items:
        raise InfrastructureError('No measurable items; refusing vacuous full credit')
    passed = sum(item.get(key) is True for item in items)
    return {'score': passed / len(items), 'gate_passed': passed == len(items),
            'passed': passed == len(items), 'passed_count': passed,
            'total': len(items), 'items': items}


def containment_result(items):
    """Items follow organizer truth order, not participant alert ordering.

    Each blocked attack node earns 1/n. Blocking the terminal node earns full
    credit and opens S7; otherwise the score is blocked/n (always below 1).
    """
    if not items or any(not isinstance(x.get('blocked'), bool) for x in items):
        raise InfrastructureError('Incomplete containment replay evidence')
    terminal = items[-1]['blocked']
    blocked = sum(x['blocked'] for x in items)
    score = 1.0 if terminal else blocked / len(items)
    return {'score': score, 'gate_passed': terminal, 'passed': terminal,
            'terminal_blocked': terminal, 'blocked_count': blocked,
            'total': len(items), 'items': items}


def validate_result(result):
    if not isinstance(result, dict):
        raise InfrastructureError('Missing structured stage result')
    score = result.get('score')
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 1:
        raise InfrastructureError('Invalid fractional stage score')
    if not isinstance(result.get('gate_passed'), bool):
        raise InfrastructureError('Missing explicit stage gate')
    return result


def pytest_result(output, returncode):
    """Parse the final pytest summary; collection/errors/skips never earn credit."""
    summaries = [line for line in output.splitlines()
                 if re.search(r'\b\d+\s+(?:passed|failed|error|errors|skipped|xfailed|xpassed)\b', line)
                 and not re.search(r'\d+\s*/\s*\d+', line)]
    if not summaries:
        return None
    counts = {k: int(v) for v, k in re.findall(
        r'\b(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed)\b', summaries[-1])}
    total = sum(counts.values())
    if not total:
        return None
    passed = counts.get('passed', 0)
    # A nonzero exit with an apparently perfect summary is an infrastructure error.
    if passed == total and returncode != 0:
        raise InfrastructureError('pytest exit code contradicts its summary')
    return {'score': passed / total, 'gate_passed': passed == total and returncode == 0,
            'passed': passed == total and returncode == 0,
            'passed_count': passed, 'total': total, 'counts': counts,
            'returncode': returncode, 'raw_stdout': output}


def ratio_result(output, returncode):
    """业务驱动打印的 "k/n passed" 汇总（含 "[normal] 5/6 passed" 这类前缀）。"""
    ratios = re.findall(r'\b(\d+)\s*/\s*(\d+)\s+passed\b', output)
    if not ratios:
        return None
    passed, total = map(int, ratios[-1])
    if not total or not 0 <= passed <= total or (passed == total and returncode):
        raise InfrastructureError('Invalid business test counts')
    return {'score': passed / total, 'gate_passed': passed == total,
            'passed': passed == total, 'passed_count': passed, 'total': total,
            'raw_stdout': output, 'returncode': returncode}


def structured_business_result(output, returncode):
    """Consume existing organizer business assertions, never infer them from HTTP status."""
    decoder = json.JSONDecoder()
    objects = []
    for index, char in enumerate(output):
        if char == '{':
            try:
                value, _ = decoder.raw_decode(output[index:])
                if isinstance(value, dict):
                    objects.append(value)
            except ValueError:
                pass
    for value in objects:
        passed, total = value.get('passed'), value.get('total')
        items = value.get('results') or value.get('checks')
        if isinstance(items, dict) and items and all(isinstance(x, bool) for x in items.values()):
            total, passed = len(items), sum(items.values())
        elif isinstance(items, list) and items:
            outcomes = [next((x[k] for k in ('pass', 'passed', 'ok') if isinstance(x.get(k), bool)),
                             None) if isinstance(x, dict) else None for x in items]
            if all(isinstance(x, bool) for x in outcomes):
                if total is not None and total != len(items):
                    raise InfrastructureError('Business test denominator contradicts result list')
                total, passed = len(items), sum(outcomes)
        if isinstance(passed, int) and not isinstance(passed, bool) and isinstance(total, int):
            if total <= 0 or not 0 <= passed <= total or (passed == total and returncode):
                raise InfrastructureError('Invalid structured business test counts')
            return {'score': passed / total, 'gate_passed': passed == total,
                    'passed': passed == total, 'passed_count': passed, 'total': total,
                    'items': items, 'raw_stdout': output, 'returncode': returncode}
    return None
