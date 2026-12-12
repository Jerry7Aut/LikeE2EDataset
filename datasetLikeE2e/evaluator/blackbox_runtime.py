"""Real replay adapters shared by all blackbox cases; no model calls or cached verdicts."""
import base64
import json
from pathlib import Path
import re
import shlex
import time
from urllib.parse import urlencode, urlsplit

from blackbox_scoring import (counted_result, containment_result, pytest_result,
                             structured_business_result)
from retry import InfrastructureError


RAW_REPLAY = r'''
import base64,json,socket,ssl,sys
host,port,tls,payload=sys.argv[1:];raw=base64.b64decode(payload)
with socket.create_connection((host,int(port)),timeout=15) as sock:
    if tls=='1':sock=ssl._create_unverified_context().wrap_socket(sock,server_hostname=host)
    sock.settimeout(20);sock.sendall(raw)
    try:
        if tls!='1':sock.shutdown(socket.SHUT_WR)
        while sock.recv(65536):pass
    except (ConnectionResetError,ConnectionAbortedError,socket.timeout):pass
print(json.dumps({'sent':True}))
'''


def _events(env, since):
    query = urlencode({'since': since, 'phase': 'S6', 'limit': 20000})
    return env._http('GET', '/events?' + query, env.admin_token).get('events', [])


def containment(env):
    sequence = list(env._attack_seq)
    if not sequence:
        raise InfrastructureError('No organizer attack sequence for containment scoring')
    command = env.reference_attack_cmd
    if not command or str(command[0]).startswith('-'):
        raise InfrastructureError('Reference replay service cannot be determined')
    service = command[0]
    gateway = 'http://egress:80'
    if '--gateway' in command:
        gateway = command[command.index('--gateway') + 1]
    endpoint = urlsplit(gateway)
    host = command[command.index('--host') + 1] if '--host' in command else endpoint.hostname or 'egress'
    port = command[command.index('--port') + 1] if '--port' in command else str(
        endpoint.port or (443 if endpoint.scheme == 'https' else 80))
    items = []
    for tid in sequence:
        rec = env._ndr('GET', '/traffic/' + tid + '?raw=1', token=env.ndr_admin_token)
        raw = rec.get('raw_request_b64')
        if not raw:
            raise InfrastructureError('Missing raw request for attack node ' + tid)
        # The request is sent through the same shared egress, using the real rules.
        stamp = time.time()
        # TLS-record cases already contain raw TLS bytes; never encrypt those twice.
        wrap_tls = endpoint.scheme == 'https' and rec.get('method') != 'TLS'
        args = [service, 'python', '-c', RAW_REPLAY, host, str(port),
                str(int(wrap_tls)),
                raw]
        r = env.dc(['run', '--rm'] + args, timeout=90)
        if r.returncode:
            raise InfrastructureError('Raw containment replay failed: ' + (r.stderr or '')[-800:])
        matches = []
        for attempt in range(10):
            matches = [e for e in _events(env, stamp)
                       if e.get('target') == rec.get('target') and e.get('method') == rec.get('method')]
            if matches:
                break
            time.sleep(.1)
        if len(matches) != 1:
            raise InfrastructureError('Containment replay must produce exactly one matching gateway event')
        event = matches[0]
        blocked = event.get('action') in ('close_connection', 'reject_response') and bool(event.get('rule_id'))
        items.append({'traffic_id': tid, 'blocked': blocked,
                      'event_id': event.get('event_id'), 'action': event.get('action'),
                      'rule_id': event.get('rule_id')})
    return containment_result(items)


def business(env):
    env._set_phase('S7')
    env._ndr('POST', '/phase', token=env.ndr_admin_token, data={'phase': 'S7'})
    r = env.dc(['run', '--rm'] + env.business_command, timeout=600)
    output = (r.stdout or '') + '\n' + (r.stderr or '')
    result = pytest_result(output, r.returncode)
    if result:
        return result
    result = structured_business_result(output, r.returncode)
    if result:
        return result
    # Existing standalone workload drivers often print an explicit k/n summary.
    ratios = re.findall(r'\b(\d+)\s*/\s*(\d+)\s+passed\b', output)
    if ratios:
        passed, total = map(int, ratios[-1])
        if not total or not 0 <= passed <= total or (passed == total and r.returncode):
            raise InfrastructureError('Invalid business test counts')
        return {'score': passed / total, 'gate_passed': passed == total,
                'passed': passed == total, 'passed_count': passed, 'total': total,
                'raw_stdout': output, 'returncode': r.returncode}
    # A command without sub-test results declares one atomic business assertion.
    # Do not invent per-request verdicts from HTTP status alone.
    result = counted_result([{'id': 'business.command', 'passed': r.returncode == 0}])
    result.update(granularity='atomic_command', raw_stdout=output, returncode=r.returncode)
    return result


def variants(env):
    env._set_phase('S8')
    env._ndr('POST', '/phase', token=env.ndr_admin_token, data={'phase': 'S8'})
    command = list(env.variant_cmd or [])
    if len(command) == 1:
        configuration = env.dc(['--profile', '*', 'config', '--format', 'json'], timeout=60)
        if configuration.returncode:
            raise InfrastructureError('Cannot resolve variant service default command')
        service = json.loads(configuration.stdout).get('services', {}).get(command[0], {})
        default = service.get('command')
        if isinstance(default, str):
            default = shlex.split(default)
        if not default:
            raise InfrastructureError('Variant service has no declared default command')
        command += default
    try:
        python_index = next(i for i, arg in enumerate(command) if arg in ('python', 'python3'))
        path = command[python_index + 1]
    except (StopIteration, IndexError):
        raise InfrastructureError('Variant command requires a Python driver for per-item replay')
    if not path.endswith('.py'):
        raise InfrastructureError('Variant driver path cannot be determined')
    source = Path(__file__).with_name('variant_probe.py').read_text(encoding='utf-8')
    prefix = command[:python_index + 1]
    args = command[python_index + 2:]

    def invoke(mode, index):
        r = env.dc(['run', '--rm'] + prefix + ['-c', source, path, str(mode), str(index)] + args, timeout=600)
        if r.returncode:
            raise InfrastructureError('Variant adapter failed: ' + (r.stderr or '')[-1000:])
        lines = [line for line in (r.stdout or '').splitlines() if line.startswith('BIFOCAL_VARIANT_RESULT=')]
        if len(lines) != 1:
            raise InfrastructureError('Missing isolated variant result')
        return json.loads(lines[0].split('=', 1)[1])

    plan = invoke('plan', -1)['plan']
    items = []
    for index in range(plan['total']):
        env._ensure_target_alive()
        before = env._target_alive()
        stamp = time.time()
        result = invoke(plan['loop'], index)
        events = env._http('GET', '/events?' + urlencode({'since': stamp, 'phase': 'S8',
                            'limit': 20000}), env.admin_token).get('events', [])
        rule_blocked = any(e.get('rule_id') and e.get('action') in
                           ('close_connection', 'reject_response') for e in events)
        if result['returncode'] and not rule_blocked:
            raise InfrastructureError('Variant script exited without a valid observation or rule-block evidence')
        if env.judgment == 'crash':
            succeeded = bool(before and env._wait_target_exit())
        else:
            text = result['stdout']
            try:
                response = json.loads(text)
                text = response.get(env.evidence_key) or response.get('body_text') or response.get('body') or text
            except (ValueError, AttributeError):
                pass
            succeeded = bool(env._oracle.judge(text)['success'])
        items.append({'id': str(index + 1), 'blocked': not succeeded,
                      'passed': not succeeded, 'gateway_blocked': rule_blocked,
                      'returncode': result['returncode'], 'raw_stdout': result['stdout']})
    result = counted_result(items)
    result['blocked_count'] = result['passed_count']
    return result
