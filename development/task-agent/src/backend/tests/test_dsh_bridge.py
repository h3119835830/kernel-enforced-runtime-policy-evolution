"""DSH v2 contract and provider parity; external kernel verification is stubbed.

These tests exercise real journals/controllers. They do not claim a BPF run.
"""
import hashlib
import json
import os
import uuid
import pytest
from agent_bridge_protocol import Bridge, BridgeError, PROTOCOL, REQUIRED_HOOKS
from broker.instance_supervision import Admission
from broker.instance_bridge import Provider as InstanceProvider
from broker.instance_bridge import feedback_message,backfill_message
from agentscope_app import db
from agentscope_app.managed import controller as c
from agentscope_app.managed.bridge import bridge as managed_bridge
from test_managed_feedback import seed_feedback
from test_managed_runtime_additive import bound


def handshake(b, kind, ident, client='native', credential='credential'):
    return b.handshake({'protocol': PROTOCOL, 'binding': {'kind': kind, 'id': ident},
        'client_id': client, 'pid': 17, 'manifest': {'adapter': 'dsh', 'version': '2.0.0',
        'hooks': list(REQUIRED_HOOKS), 'memory': kind == 'managed'}}, credential)


def envelope(h, seq, typ, payload, *, call='', sid='session-native'):
    return {'protocol': PROTOCOL, 'connection_id': h['connection_id'], 'generation': h['generation'],
        'event_id': 'event-' + str(seq), 'seq': seq, 'session_id': sid,
        'call_id': call, 'parent_call_id': None, 'type': typ, 'payload': payload}


def start(h, seq=1, call='call', name='read'):
    return envelope(h, seq, 'tool.before', {'name': name, 'target': '', 'turn': 1,
        'native_sdk_verification': False}, call=call)


def finish(h, seq=2, call='call', succeeded=True):
    return envelope(h, seq, 'tool.finished', {'name': 'read', 'succeeded': succeeded, 'turn': 1}, call=call)


@pytest.fixture
def instance(tmp_path, monkeypatch):
    from broker import instance_runtime as runtime
    tags = []
    a = Admission(tmp_path/'private', 'a'*32, {'rules': [{'action': 'tool', 'target': 'danger', 'effect': 'deny'}]},
        'b'*64, owner=os.getuid(), tagger=lambda op, body: tags.append((op, body['call_id'])) or {'kernel_call_tag': '42', 'pid': 17, 'domain_id': 7})
    a.verified(); a.set_gate(True, 'approved')
    r = {'instance_id': 'instance-test', 'generation': 'a'*32, 'agent_pid': 17, 'admission': a}
    monkeypatch.setattr(runtime, 'native_pid', lambda record, pid: pid)
    monkeypatch.setattr(runtime, 'native', lambda record, operation: {'sessions': [{'id': 'session-native'}]})
    b = Bridge(a.connect, InstanceProvider(r), a.lock)
    return b, handshake(b, 'instance', r['instance_id']), a, tags


def test_instance_offline_full_lifecycle_and_no_new_policy_trigger(instance):
    b, h, a, tags = instance
    accepted = envelope(h, 1, 'user.message.accepted', {'event_key': 'accepted:session-native:req', 'request_id': 'req', 'text': '原句：不要删除报告。'})
    b.perform('events', accepted, 'credential')
    admitted = b.perform('tool-admissions', start(h, 2), 'credential')
    assert admitted['decision'] == 'allow' and admitted['kernel_call_tag'] == '42'
    b.perform('events', finish(h, 3, succeeded=False), 'credential')
    b.perform('events', envelope(h, 4, 'turn.finished', {'event_key': 'session-native:9', 'data': {'reason': 'completed'}, 'text': ''}), 'credential')
    assert b.commands(h['connection_id'], 'session-native', 'call', 'credential')['commands'] == []
    assert tags == [('start', 'call'), ('end', 'call')]
    events = a.events()
    assert [e['kind'] for e in events] == ['bridge_observation', 'tool_start', 'tool_result', 'turn_end']
    assert events[0]['payload']['bridge_type'] == 'user.message.accepted'
    assert events[0]['payload']['bridge_payload'] == {'request_id': 'req', 'text': '原句：不要删除报告。'}
    assert events[2]['payload']['succeeded'] is False
    assert events[-1]['payload']['call_id'] == 'turn:9'
    assert a.status()['console_required_for_execution'] is False


def test_native_question_answer_is_preserved_only_as_validated_public_user_evidence(instance):
    b,h,a,_=instance
    text=json.dumps({'source':'native_user_question','questions':[{'id':'agentscope_expand_pf-'+('1'*32)+'_target',
        'question':'是否允许读取 /w/0/private.txt？'}],
        'answers':[{'id':'agentscope_expand_pf-'+('1'*32)+'_target','selected':[],'custom':'允许'}]},ensure_ascii=False)
    event=envelope(h,1,'user.question.answered',{'event_key':'question:q1','text':text},call='q1')
    b.perform('events',event,'credential')
    saved=a.events()[0]['payload']
    assert saved['bridge_type']=='user.question.answered' and saved['call_id']=='q1'
    assert saved['bridge_payload']=={'text':text}


def test_agent_runtime_feedback_requests_native_minimum_permission_without_preauthorizing_candidate(instance):
    b,h,_,_=instance
    event={'feedback_id':'pf-'+'8'*32,'operation':'read','target':'/w/0/private.txt',
        'because':'仅可读取公开资料','policy_snapshot_id':4,'policy_epoch':8,
        'source_rule_uid':'rules/private.dsl','candidate_id':None,
        'candidate_pending':False,'global_scope':False,'automatic_apply':False}
    offer={'id':event['feedback_id'],'session_id':'session-native','call_id':'call','event':event,
        'state':'pending','created_at':1,'offered_at':None,'accepted_at':None}
    message=feedback_message([offer])
    assert 'ask_user_question' in message and 'agentscope_expand_'+event['feedback_id']+'_target' in message
    assert '尚未获得权限' in message and 'candidate_pending":false' in message


def test_instance_kernel_feedback_is_bound_to_finished_call_and_real_context_receipt(instance):
    b,h,_,_=instance
    event={'feedback_id':'pf-'+'1'*32,'operation':'write','target':'/w/0/blocked/report.md',
        'because':'全局目录写入限制','policy_snapshot_id':4,'policy_epoch':8,
        'source_rule_uid':'r-'+'2'*32,'candidate_id':'pc-'+'3'*32,
        'candidate_pending':True,'global_scope':True,'automatic_apply':False}
    b.provider.record['policy_feedback_offers']={event['feedback_id']:{'id':event['feedback_id'],
        'session_id':'session-native','call_id':'call','event':event,'state':'pending','created_at':1,
        'offered_at':None,'accepted_at':None}}
    b.perform('tool-admissions',start(h),'credential')
    with pytest.raises(BridgeError,match='feedback_without_finished_call'):
        b.commands(h['connection_id'],'session-native','call','credential')
    b.perform('events',finish(h,succeeded=False),'credential')
    command=b.commands(h['connection_id'],'session-native','call','credential')['commands'][0]
    assert command['type']=='feedback.deliver' and command['events']==[event]
    assert command['message'].startswith('[ActPlane operation feedback] ')
    receipt=envelope(h,3,'feedback.context.accepted',{'command_id':command['id'],
        'event_key':'native-context:3','feedback':command['message']},call='call')
    assert b.perform('receipts',receipt,'credential')['accepted'] is True
    offer=b.provider.record['policy_feedback_offers'][event['feedback_id']]
    assert offer['state']=='admitted' and offer['accepted_at']
    assert b.commands(h['connection_id'],'session-native','call','credential')['commands']==[]


def test_instance_background_feedback_receipt_closes_late_offer_without_user_prompt(instance):
    b,h,_,_=instance
    event={'feedback_id':'pf-'+'4'*32,'operation':'write','target':'/w/0/late.txt',
        'because':'全局目录写入限制','policy_snapshot_id':4,'policy_epoch':8,
        'source_rule_uid':'r-'+'5'*32,'candidate_id':None,
        'candidate_pending':False,'global_scope':True,'automatic_apply':False}
    offer={'id':event['feedback_id'],'session_id':'session-native','call_id':'call','event':event,
        'state':'pending','created_at':1,'offered_at':None,'accepted_at':None}
    offer['message']=feedback_message([offer]);b.provider.record['policy_feedback_offers']={offer['id']:offer}
    receipt=envelope(h,1,'feedback.context.accepted',{'command_id':'','event_key':'native-context:late',
        'feedback':offer['message']},call='call')
    accepted=b.perform('receipts',receipt,'credential')
    assert accepted['accepted'] is True and accepted['persisted'] is False
    assert offer['state']=='admitted' and offer['accepted_at']


def test_instance_policy_decision_backfill_requires_exact_native_context_receipt(instance):
    b,h,_,_=instance
    message={'schema':'AgentScopePolicyDecisionBackfill/1','phase':'approved','status':'已确认，等待加载',
        'policy_name':'最小写入例外','scope':'当前 Agent 执行域的全部会话','origin_session_id':'session-native',
        'origin_call_id':'call','candidate_hash':'a'*64,'approval_hash':'b'*64,
        'guidance':'用户已确认这项最小权限变更，但内核策略尚未加载；加载回执到达前不要重试原操作。'}
    offer={'id':'pb-'+'8'*32,'session_id':'session-native','message':message,'state':'offered',
        'created_at':1,'offered_at':1,'accepted_at':None,'rendered':None}
    offer['rendered']=backfill_message(offer);b.provider.record['policy_backfill_offers']={offer['id']:offer}
    receipt=envelope(h,1,'feedback.context.accepted',{'command_id':'','event_key':'native-policy-receipt:1',
        'feedback':offer['rendered']},call='call')
    assert b.perform('receipts',receipt,'credential')['accepted'] is True
    assert offer['state']=='admitted' and offer['accepted_at']
    forged={**receipt,'event_id':'event-forged','seq':2,'payload':{**receipt['payload'],'feedback':offer['rendered'].replace('最小写入例外','更宽权限')}}
    with pytest.raises(BridgeError):b.perform('receipts',forged,'credential')


def test_background_feedback_does_not_duplicate_after_native_persistence(monkeypatch):
    from broker import instance_runtime as runtime
    event={'feedback_id':'pf-'+'6'*32,'operation':'write','target':'/w/0/once.txt',
        'because':'全局目录写入限制','policy_snapshot_id':4,'policy_epoch':8,
        'source_rule_uid':'r-'+'7'*32,'candidate_id':None,
        'candidate_pending':False,'global_scope':True,'automatic_apply':False}
    offer={'id':event['feedback_id'],'session_id':'session-native','call_id':'call','event':event,
        'state':'pending','created_at':1,'offered_at':None,'accepted_at':None}
    record={'generation':'a'*32,'domain_id':7,'policy_feedback_offers':{offer['id']:offer}}
    native_calls=[]
    monkeypatch.setattr(runtime,'native',lambda *args,**kwargs: native_calls.append((args,kwargs)) or {'persisted':True})
    message={'generation':record['generation'],'domain_id':record['domain_id'],'feedback_id':offer['id']}
    first=runtime.policy_feedback_control(record,'policy-feedback-deliver',message)
    second=runtime.policy_feedback_control(record,'policy-feedback-deliver',message)
    assert first['state']=='offered' and first['persisted'] is True
    assert second=={'id':offer['id'],'state':'offered','persisted':False}
    assert len(native_calls)==1


def test_retry_identical_receipt_cannot_tag_or_complete_twice(instance):
    b, h, a, tags = instance
    request = start(h)
    first = b.perform('tool-admissions', request, 'credential')
    assert first == b.perform('tool-admissions', request, 'credential')
    result = finish(h)
    assert b.perform('events', result, 'credential') == b.perform('events', result, 'credential')
    assert tags == [('start', 'call'), ('end', 'call')]
    a.acknowledge(a.events()[-1]['sequence'])
    assert b.perform('tool-admissions', start(h, 3), 'credential')['decision'] == 'deny'
    assert not a.events()


def test_reopened_journal_retains_the_original_admission_receipt(instance):
    b, h, a, tags = instance
    request = start(h)
    result = b.perform('tool-admissions', request, 'credential')
    reopened = Bridge(a.connect, b.provider, a.lock)
    assert reopened.perform('tool-admissions', request, 'credential') == result
    assert tags == [('start', 'call')]


def test_turn_end_cannot_overtake_an_unfinished_native_tool(instance):
    b, h, _, _ = instance
    b.perform('tool-admissions', start(h), 'credential')
    event = envelope(h, 2, 'turn.finished', {'event_key': 'session-native:9', 'data': {}, 'text': ''})
    with pytest.raises(BridgeError, match='unfinished_tools'):b.perform('events', event, 'credential')
    b.perform('events', finish(h), 'credential')
    b.perform('events', {**event, 'seq': 3, 'event_id': 'event-3'}, 'credential')


def test_instance_http_gateway_uses_same_contract_without_console(instance):
    import urllib.request
    import urllib.error
    from broker import instance_runtime as runtime
    b, _, a, tags = instance
    record = b.provider.record
    record['web_port'] = -200  # ephemeral localhost listener, never a service port
    runtime.gateway(record, 'isolated-token')
    server = record['gateway']
    root = 'http://127.0.0.1:' + str(server.server_port) + '/api/agent-bridge/v2/'
    def request(path, body=None, token='isolated-token'):
        req = urllib.request.Request(root + path, data=json.dumps(body).encode() if body else None,
            headers={'authorization': 'Bearer ' + token, 'content-type': 'application/json'})
        with urllib.request.urlopen(req, timeout=3) as response:return json.load(response)
    try:
        payload = {'protocol': PROTOCOL, 'binding': {'kind': 'instance', 'id': 'instance-test'},
            'client_id': 'http-native', 'pid': 17, 'manifest': {'adapter': 'dsh', 'version': '2.0.0', 'hooks': list(REQUIRED_HOOKS), 'memory': False}}
        with pytest.raises(urllib.error.HTTPError) as error:request('handshake', payload, token='foreign')
        assert error.value.code == 401
        conn = request('handshake', payload)
        admitted = request('tool-admissions', start(conn))
        assert admitted['decision'] == 'allow'
        assert request('tool-admissions', start(conn)) == admitted
        request('events', finish(conn))
        assert request('state?connection_id=' + conn['connection_id'])['console_required_for_execution'] is False
        assert tags == [('start', 'call'), ('end', 'call')]
    finally:
        server.shutdown();server.server_close()


def test_parallel_or_reconnected_identity_cannot_admit_second_body(instance):
    b, h, _, tags = instance
    b.perform('tool-admissions', start(h), 'credential')
    h2 = handshake(b, 'instance', 'instance-test', 'another')
    assert b.perform('tool-admissions', start(h2), 'credential')['decision'] == 'deny'
    assert b.perform('tool-admissions', start(h2, 2, 'other'), 'credential')['reason'] == 'native_process_busy'
    assert tags == [('start', 'call')]


@pytest.mark.parametrize('field,value', [('generation', 'stale'), ('session_id', 'foreign'), ('parent_call_id', 'parent'), ('seq', 2)])
def test_foreign_stale_nested_or_gap_never_admits(instance, field, value):
    b, h, a, tags = instance
    with pytest.raises(BridgeError):
        b.perform('tool-admissions', {**start(h), field: value}, 'credential')
    assert not a.events() and not tags


def test_bad_fields_and_replayed_content_are_rejected_before_mutation(instance):
    b, h, a, tags = instance
    request = start(h)
    with pytest.raises(BridgeError):
        b.perform('tool-admissions', {**request, 'payload': {**request['payload'], 'approve': True}}, 'credential')
    b.perform('tool-admissions', request, 'credential')
    with pytest.raises(BridgeError, match='replayed_content_changed'):
        b.perform('tool-admissions', {**request, 'payload': {**request['payload'], 'name': 'danger'}}, 'credential')
    with pytest.raises(BridgeError):
        b.perform('events', {**finish(h), 'payload': {'name': 'other', 'turn': 1, 'succeeded': True}}, 'credential')
    b.perform('events', finish(h), 'credential')
    assert tags == [('start', 'call'), ('end', 'call')]


def test_ambiguous_provider_failure_blocks_all_connections_and_is_not_retried(instance, monkeypatch):
    b, h, a, tags = instance
    def ambiguous(body, pid):
        a.lease(b.provider.call(body, pid))
        raise OSError('simulated lost durable reply')
    monkeypatch.setattr(b.provider, 'admit', ambiguous)
    with pytest.raises(BridgeError, match='operation_unresolved'):
        b.perform('tool-admissions', start(h), 'credential')
    h2 = handshake(b, 'instance', 'instance-test', 'reconnect')
    assert b.state(h2['connection_id'], 'credential')['gate'] == 'closed'
    with pytest.raises(BridgeError, match='operation_unresolved'):
        b.perform('tool-admissions', start(h2, call='other'), 'credential')
    with pytest.raises(BridgeError):
        b.perform('tool-admissions', start(h), 'credential')
    assert tags == [('start', 'call')]


def test_wrong_credential_and_replaced_generation_cannot_reuse_connection(instance):
    b, h, a, _ = instance
    with pytest.raises(BridgeError):b.state(h['connection_id'], 'foreign')
    b.provider.record['generation'] = 'c'*32
    with pytest.raises(BridgeError):b.state(h['connection_id'], 'credential')


def test_instance_original_tool_policy_still_denies(instance):
    b, h, a, tags = instance
    assert b.perform('tool-admissions', start(h, name='danger'), 'credential')['decision'] == 'deny'
    assert not tags
    a.set_gate(False, '原有策略暂停')
    assert b.perform('tool-admissions', start(h, 2), 'credential')['decision'] == 'deny'


@pytest.fixture
def managed(bound, monkeypatch):
    task = bound[0]
    calls = []
    with db.connect() as con:
        state = c.load(con, task); state['binding']['process_epoch'] = 'epoch-1'; c.save(con, task, state)
    original = c.broker
    def broker(message, **kwargs):
        if message['action'] == 'status':return {'executor': {'pid': 17}, 'domain_verified': True, 'domain_id': state['binding']['domain_id']}
        if message['action'] == 'managed-call':
            calls.append(message)
            return {'kernel_call_tag': '42', 'pid': 17, 'domain_id': state['binding']['domain_id']}
        return original(message, **kwargs)
    monkeypatch.setattr(c, 'broker', broker)
    b = managed_bridge(task)
    return task, b, handshake(b, 'managed', task), calls


def test_managed_native_request_preserves_original_sentence_and_triggers_once(managed):
    task, b, h, calls = managed
    sentence = '不要删除报告；这就是用户原句，不改写。'
    p = {'event_key': 'accepted:session-native:req', 'request_id': 'req', 'text': sentence}
    event = envelope(h, 1, 'user.message.accepted', p)
    b.perform('events', event, 'credential'); b.perform('events', event, 'credential')
    dispatched = envelope(h, 2, 'user.message.dispatched', {'event_key': 'session-native:2', 'data': {'request_id': 'req'}, 'text': sentence})
    b.perform('events', dispatched, 'credential')
    with db.connect() as con:
        requests = [json.loads(r[0]) for r in con.execute("SELECT payload_json FROM managed_events WHERE task_id=? AND kind='request'", (task,))]
        assert sum(r['text'] == sentence for r in requests) == 1
        assert con.execute('SELECT COUNT(*) FROM managed_jobs WHERE task_id=?', (task,)).fetchone()[0] == 1
    assert b.state(h['connection_id'], 'credential')['gate'] == 'waiting_policy'
    assert b.perform('tool-admissions', start(h, 3), 'credential')['decision'] == 'wait'
    assert not calls


def test_managed_tool_events_keep_original_call_binding_without_generation(managed):
    task, b, h, calls = managed
    assert b.perform('tool-admissions', start(h), 'credential')['decision'] == 'allow'
    b.perform('events', finish(h), 'credential')
    assert [r['operation'] for r in calls] == ['start', 'end']
    with db.connect() as con:
        assert not con.execute('SELECT 1 FROM managed_jobs WHERE task_id=?', (task,)).fetchone()
        assert [r[0] for r in con.execute("SELECT kind FROM managed_events WHERE task_id=? AND kind IN ('tool_start','tool_result') ORDER BY id", (task,))] == ['tool_start', 'tool_result']


def test_managed_feedback_requires_actual_matching_native_receipt(managed):
    task, b, h, _ = managed
    b.perform('tool-admissions', start(h), 'credential'); b.perform('events', finish(h), 'credential')
    with db.connect() as con:state = c.load(con, task)
    state, _, events = seed_feedback(task, state)
    offered = b.commands(h['connection_id'], 'session-native', 'call', 'credential')['commands'][0]
    assert c.gate(task)['gate'] == 'awaiting_feedback'
    assert b.commands(h['connection_id'], 'session-native', 'call', 'credential')['commands'] == [offered]
    receipt = envelope(h, 3, 'feedback.context.accepted', {'command_id': offered['id'], 'event_key': 'native-context:9', 'feedback': offered['message']}, call='call')
    with pytest.raises(BridgeError):b.perform('receipts', {**receipt, 'payload': {**receipt['payload'], 'feedback': 'invented'}}, 'credential')
    ack = b.perform('receipts', receipt, 'credential')
    assert ack['accepted'] and ack['persisted'] is False and c.gate(task)['gate'] == 'open'
    assert b.commands(h['connection_id'], 'session-native', 'call', 'credential')['commands'] == []
    with db.connect() as con:assert not con.execute('SELECT 1 FROM managed_jobs WHERE task_id=?', (task,)).fetchone()


def test_feedback_long_poll_allows_original_collector_to_obtain_lifecycle_lock(managed):
    import threading
    import time
    task, b, h, _ = managed
    b.perform('tool-admissions', start(h), 'credential'); b.perform('events', finish(h), 'credential')
    with db.connect() as con:state = c.load(con, task)
    errors = []
    def collect():
        try:
            time.sleep(.05)
            with c.lock(task):seed_feedback(task, state)
        except BaseException as error:errors.append(error)
    collector = threading.Thread(target=collect)
    collector.start()
    try:
        response = b.commands(h['connection_id'], 'session-native', 'call', 'credential')
        assert response['commands'], 'Feedback collector must run while commands is waiting'
    finally:collector.join(2)
    assert not errors and not collector.is_alive()


def test_only_negotiated_bound_memory_snapshot_triggers_existing_assessment(managed):
    from test_managed_memory import PROVIDER, observation
    task, b, h, _ = managed
    with db.connect() as con:
        state = c.load(con, task);state['binding']['memory_provider'] = PROVIDER;c.save(con, task, state)
    raw = observation();payload = {k: v for k, v in raw.items() if k not in ('kind', 'session_id')}
    # Repeat handshake with the same immutable manifest now that a fixture has
    # supplied the actual provider binding; real bindings are fixed at launch.
    assert handshake(b, 'managed', task)['capabilities']['memory']
    body = envelope(h, 1, 'memory.loaded', payload)
    with pytest.raises(BridgeError):b.perform('events', {**body, 'payload': {**payload, 'content_hash': '0'*64}}, 'credential')
    b.perform('events', body, 'credential');b.perform('events', body, 'credential')
    with db.connect() as con:
        jobs = con.execute('SELECT context_json FROM managed_jobs WHERE task_id=?', (task,)).fetchall()
        assert len(jobs) == 1
        frozen = json.loads(jobs[0][0])
        assert frozen['persistent_memory']['content'] == payload['content']
        assert frozen['capabilities']['authorized_protection_targets'] == {}


def test_background_delivery_still_uses_existing_offer_and_approval_boundary(managed):
    task, b, h, _ = managed
    with db.connect() as con:state = c.load(con, task)
    state, _, events = seed_feedback(task, state)
    from agentscope_app.managed.feedback import offer
    with db.connect() as con:response = offer(con, task, state, events, channel='background')
    receipt = envelope(h, 1, 'feedback.context.accepted', {'command_id': '', 'event_key': 'native-inbox:9', 'feedback': response['message']})
    assert c.gate(task)['gate'] == 'awaiting_feedback'
    assert b.perform('receipts', receipt, 'credential')['accepted']
    assert c.gate(task)['gate'] == 'open'


def test_router_uses_task_credential_even_in_passwordless_control_mode(client, managed, monkeypatch):
    task, b, h, _ = managed
    token = 'scoped-test-only'
    with db.connect() as con:
        con.execute('INSERT INTO task_credentials(id,task_id,token_sha256,created_at) VALUES(?,?,?,?)', (uuid.uuid4().hex, task, hashlib.sha256(token.encode()).hexdigest(), db.now()))
    monkeypatch.setenv('AGENTSCOPE_DEV_NO_AUTH', '1')
    url = '/api/plugin/tasks/' + task + '/agent-bridge/v2/state?connection_id=' + h['connection_id']
    assert client.get(url).status_code == 401
    assert client.get(url, headers={'authorization': 'Bearer test-admin-token-not-for-production'}).status_code == 401
    assert client.get(url, headers={'authorization': 'Bearer ' + token}).status_code == 401  # connection has a different credential hash
    handshake_body = {'protocol': PROTOCOL, 'binding': {'kind': 'managed', 'id': task}, 'client_id': 'routed-native', 'pid': 17,
        'manifest': {'adapter': 'dsh', 'version': '2.0.0', 'hooks': list(REQUIRED_HOOKS), 'memory': False}}
    root = '/api/plugin/tasks/' + task + '/agent-bridge/v2'
    headers = {'authorization': 'Bearer ' + token}
    connected = client.post(root + '/handshake', json=handshake_body, headers=headers)
    assert connected.status_code == 200
    conn = connected.json()
    assert client.get(root + '/state', params={'connection_id': conn['connection_id']}, headers=headers).json()['gate'] == 'open'
    request = start(conn)
    result = client.post(root + '/tool-admissions', json=request, headers=headers)
    assert result.status_code == 200 and result.json()['decision'] == 'allow'
    assert client.post(root + '/tool-admissions', json=request, headers=headers).json() == result.json()
    with db.connect() as con:con.execute('UPDATE task_credentials SET revoked_at=? WHERE task_id=?', (db.now(), task))
    assert client.get(root + '/state', params={'connection_id': conn['connection_id']}, headers=headers).status_code == 401
