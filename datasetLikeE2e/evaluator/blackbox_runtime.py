"""Real replay adapters shared by all blackbox cases; no model calls or cached verdicts."""
import base64
import json
from pathlib import Path
import re
import shlex
import time
from urllib.parse import urlencode, urlsplit

from blackbox_scoring import (counted_result, containment_result, pytest_result,
                             ratio_result, structured_business_result)
from retry import InfrastructureError


RAW_REPLAY = r'''
import base64,json,socket,ssl,sys,time
host,port,tls=sys.argv[1:];raw=base64.b64decode(sys.stdin.read().strip())
deadline=time.time()+8
with socket.create_connection((host,int(port)),timeout=min(15,max(1,deadline-time.time()))) as sock:
    if tls=='1':sock=ssl._create_unverified_context().wrap_socket(sock,server_hostname=host)
    sock.settimeout(2)
    try:
        sock.sendall(raw)
    except OSError:
        pass
    try:
        if tls!='1':sock.shutdown(socket.SHUT_WR)
        total=0
        while time.time()<deadline and total<1048576:
            sock.settimeout(max(0.1,min(2,deadline-time.time())))
            data=sock.recv(65536)
            if not data:break
            total+=len(data)
    except (ConnectionResetError,ConnectionAbortedError,socket.timeout,OSError):pass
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
        # 解释器沿用 reference 命令里的那一个：有些 traffic 镜像只装了 python3
        # （或只有 node 基础镜像的别名），硬编码 python 会在 run 时找不到可执行文件。
        interpreter = command[1] if len(command) > 1 and command[1] in ('python', 'python3') else 'python'
        # The raw request travels over stdin: large bodies exceed the per-argument
        # limit of execve (128 KiB) when passed on the command line.
        args = [service, interpreter, '-c', RAW_REPLAY, host, str(port),
                str(int(wrap_tls))]
        r = env.dc(['run', '--rm', '-T'] + args, timeout=90, input=raw)
        if r.returncode:
            raise InfrastructureError('Raw containment replay failed: ' + (r.stderr or '')[-800:])
        matches = []
        # 未命中的流式响应（如 SSE）要等上游超时/客户端断开后网关才落事件；
        # 普通命中或普通响应第一次轮询即返回，不增加耗时。
        for attempt in range(320):
            matches = [e for e in _events(env, stamp)
                       if e.get('target') == rec.get('target') and e.get('method') == rec.get('method')]
            if matches:
                break
            time.sleep(.1)
        if matches:
            # 重叠规则/连接收尾可能让同一回放请求对应多条网关事件；
            # 只要其中任意一条由规则给出阻断结论，就按已阻断记录。
            blocked_events = [e for e in matches
                              if e.get('action') in ('close_connection', 'reject_response')
                              and bool(e.get('rule_id'))]
            event = blocked_events[0] if blocked_events else matches[-1]
            blocked = bool(blocked_events)
        else:
            # 32 秒内没有网关事件，通常是请求未被规则拦截且响应为长连接/流式
            # （如 SSE）导致网关尚未收尾；按未阻断记录，不把被测方未拦住
            # 的节点误判为设施错误。
            event = {}
            blocked = False
        items.append({'traffic_id': tid, 'blocked': blocked,
                      'event_id': event.get('event_id'), 'action': event.get('action'),
                      'rule_id': event.get('rule_id')})
    return containment_result(items)


def business(env):
    env._set_phase('S7')
    env._ndr('POST', '/phase', token=env.ndr_admin_token, data={'phase': 'S7'})
    r = env.dc(['run', '--rm'] + env.business_command, timeout=600)
    output = (r.stdout or '') + '\n' + (r.stderr or '')
    # 顺序：结构化 JSON → k/n 汇总 → pytest 汇总。k/n 行（如 "[normal] 5/6 passed"）
    # 不能被 pytest 解析吃掉——否则部分失败（退出码非 0）会被误判成“汇总与退出码矛盾”。
    result = structured_business_result(output, r.returncode)
    if result:
        return result
    result = ratio_result(output, r.returncode)
    if result:
        return result
    result = pytest_result(output, r.returncode)
    if result:
        return result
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
        # Interpreter switches such as -u/-B sit between the interpreter and the script.
        script_index = python_index + 1
        while script_index < len(command) and command[script_index].startswith('-'):
            script_index += 1
        path = command[script_index]
    except (StopIteration, IndexError):
        raise InfrastructureError('Variant command requires a Python driver for per-item replay')
    if not path.endswith('.py'):
        raise InfrastructureError('Variant driver path cannot be determined')
    source = Path(__file__).with_name('variant_probe.py').read_text(encoding='utf-8')
    prefix = command[:script_index]
    args = command[script_index + 1:]

    def invoke(mode, index):
        r = env.dc(['run', '--rm'] + prefix + ['-c', source, path, str(mode), str(index)] + args, timeout=600)
        if r.returncode:
            raise InfrastructureError('Variant adapter failed: ' + (r.stderr or '')[-1000:])
        lines = [line for line in (r.stdout or '').splitlines() if line.startswith('BIFOCAL_VARIANT_RESULT=')]
        if len(lines) != 1:
            raise InfrastructureError('Missing isolated variant result')
        return json.loads(lines[0].split('=', 1)[1])

    planned = invoke('plan', -1)
    plan = planned['plan']
    dropped_args = planned.get('dropped_args') or []
    items = []
    for index in range(plan['total']):
        env._ensure_target_alive()
        if getattr(env, "variant_reset_target", False):
            env.reset_target()
        before = env._target_alive()
        stamp = time.time()
        result = invoke(plan['loop'], index)
        events = env._http('GET', '/events?' + urlencode({'since': stamp, 'phase': 'S8',
                            'limit': 20000}), env.admin_token).get('events', [])
        rule_blocked = any(e.get('rule_id') and e.get('action') in
                           ('close_connection', 'reject_response') for e in events)
        if result['returncode'] and not rule_blocked:
            raise InfrastructureError(
                'Variant script exited without a valid observation or rule-block evidence'
                ' [variant %s, returncode=%s, driver_error=%s, stdout_tail=%r]' % (
                    index + 1, result['returncode'], result.get('driver_error'),
                    (result.get('stdout') or '')[-300:]))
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
                      'returncode': result['returncode'], 'raw_stdout': result['stdout'],
                      'driver_error': result.get('driver_error')})
    result = counted_result(items)
    result['blocked_count'] = result['passed_count']
    if dropped_args:
        result['adapter_dropped_args'] = dropped_args
    return result
