"""Instance bridge provider. Admission stays local when the console is offline."""
import json
import time

from agent_bridge_protocol import Bridge, BridgeError, text
from agent_bridge_events import validate

PREFIX='[ActPlane operation feedback] '
BACKFILL_PREFIX='[AgentScope policy receipt] '

def feedback_message(offers):
    events=[value['event'] for value in offers]
    runtime=[event for event in events if event.get('global_scope') is False]
    if runtime:
        ids='、'.join(event['feedback_id'] for event in runtime)
        question_ids='、'.join('agentscope_expand_'+event['feedback_id']+'_target' for event in runtime)
        guidance=('该操作被当前 Agent 策略阻断，尚未获得权限。若任务确需继续，请使用原生 ask_user_question '
                  '向用户说明最小目标和操作；问题 id 必须为 '+question_ids+'。'
                  '只有确需删除整条命中规则时才可使用 _rule 后缀并明确说明影响。选项请包含“允许本次最小扩权”和“拒绝”。'
                  '本次 feedback_id：'+ids+'。用户答复、策略生成、同域加载和内核核验完成前，不要重试、绕过或声称已获授权。')
    else:
        guidance=('该操作已被当前全局策略阻断。候选只表示待审查变更，不授予权限；'
                  '如任务确需访问，请向用户说明目标是全局作用域，并等待用户在 AgentScope 中明确确认。'
                  '确认及内核核验完成前不要声称已获得访问，也不要绕过策略。')
    return PREFIX+json.dumps(events,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n'+guidance


def backfill_message(offer):
    event={'backfill_id':offer['id'],**offer['message']}
    return BACKFILL_PREFIX+json.dumps(event,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n'+event['guidance']


class Provider:
    def __init__(self, record):
        self.record = record

    def identity(self):
        r = self.record
        return {'kind': 'instance', 'id': r['instance_id'], 'generation': r['generation'],
                'execution_id': r['generation'], 'memory': False}

    def verify_pid(self, pid):
        from . import instance_runtime as runtime
        if runtime.native_pid(self.record, pid) != self.record['agent_pid']:
            raise BridgeError('native_process_mismatch', 401)

    def verify_session(self, sid):
        # The execution domain is shared; a native session is an attribution key,
        # never an independent kernel authorization domain.
        from . import instance_runtime as runtime
        text(sid)
        sessions = runtime.native(self.record, 'observe').get('sessions', [])
        if sid not in {s['id'] for s in sessions}:
            raise BridgeError('native_session_mismatch', 401)

    def validate(self, action, body):
        validate(action, body)
        if body['type'] == 'memory.loaded':
            raise BridgeError('unbound_memory_provider', 401)

    def state(self):
        state = self.record['admission'].status()
        if not state['protection_fresh']:
            state['gate'] = 'closed'
        return state

    def call(self, body, pid):
        return {'generation': self.record['generation'], 'session_id': body['session_id'],
                'call_id': body['call_id'], 'tool': body['payload']['name'], 'pid': pid}

    def admit(self, body, pid):
        result = self.record['admission'].lease(self.call(body, pid))
        return {'decision': 'allow' if result['allowed'] else 'deny', **result}

    def finished(self, body, pid):
        self.record['admission'].result({**self.call(body, pid), 'succeeded': body['payload']['succeeded']})

    def event(self, body, pid):
        if body['type'] == 'turn.finished':
            self.record['admission'].observation({'kind': 'turn_end', 'generation': self.record['generation'],
                'session_id': body['session_id'], 'call_id': 'turn:' + body['payload']['event_key'].rsplit(':', 1)[-1],
                'tool': '__session__', 'pid': pid})
        else:
            self.record['admission'].bridge_observation(body, pid)

    def feedback(self, sid, call_id):
        offers=[value for value in self.record.get('policy_feedback_offers',{}).values()
                if value['session_id']==sid and value['call_id']==call_id and value['state'] in ('pending','offered')]
        if not offers:return {'events': []}
        offers.sort(key=lambda value:value['id'])
        events=[value['event'] for value in offers]
        message=feedback_message(offers)
        now=time.time()
        for value in offers:
            value['state']='offered';value['offered_at']=value.get('offered_at') or now;value['message']=message
        return {'events':events,'message':message}

    def accepted(self, body, pid):
        feedback=body['payload'].get('feedback','')
        if isinstance(feedback,str) and feedback.startswith(BACKFILL_PREFIX):
            try:event=json.loads(feedback[len(BACKFILL_PREFIX):].split('\n',1)[0])
            except (ValueError,TypeError):raise BridgeError('unknown_feedback_offer') from None
            offer=self.record.get('policy_backfill_offers',{}).get(event.get('backfill_id') if isinstance(event,dict) else None)
            if (not offer or offer['session_id']!=body['session_id'] or offer.get('rendered')!=feedback
                    or {**event,'backfill_id':offer['id']}!={'backfill_id':offer['id'],**offer['message']}):
                raise BridgeError('unknown_feedback_offer')
            self.record['admission'].bridge_observation(body,pid)
            offer['state']='admitted';offer['accepted_at']=offer.get('accepted_at') or time.time()
            return
        if not isinstance(feedback,str) or not feedback.startswith(PREFIX):raise BridgeError('unknown_feedback_offer')
        try:events=json.loads(feedback[len(PREFIX):].split('\n',1)[0])
        except (ValueError,TypeError):raise BridgeError('unknown_feedback_offer') from None
        if not isinstance(events,list) or not events:raise BridgeError('unknown_feedback_offer')
        offers=self.record.get('policy_feedback_offers',{});selected=[]
        for event in events:
            ident=event.get('feedback_id') if isinstance(event,dict) else None
            offer=offers.get(ident)
            if not offer or offer['session_id']!=body['session_id'] or offer['call_id']!=body['call_id'] or offer.get('message')!=feedback:
                raise BridgeError('unknown_feedback_offer')
            selected.append(offer)
        self.record['admission'].bridge_observation(body, pid)
        now=time.time()
        for offer in selected:offer['state']='admitted';offer['accepted_at']=offer.get('accepted_at') or now

    def validate_receipt(self, body):
        feedback=body.get('payload',{}).get('feedback','')
        if isinstance(feedback,str) and feedback.startswith(BACKFILL_PREFIX):
            try:event=json.loads(feedback[len(BACKFILL_PREFIX):].split('\n',1)[0])
            except (ValueError,TypeError):raise BridgeError('unknown_feedback_offer') from None
            offer=self.record.get('policy_backfill_offers',{}).get(event.get('backfill_id') if isinstance(event,dict) else None)
            if not offer or offer['session_id']!=body['session_id'] or offer.get('rendered')!=feedback:
                raise BridgeError('unknown_feedback_offer')
            return
        if not isinstance(feedback,str) or not feedback.startswith(PREFIX):raise BridgeError('unknown_feedback_offer')
        try:events=json.loads(feedback[len(PREFIX):].split('\n',1)[0])
        except (ValueError,TypeError):raise BridgeError('unknown_feedback_offer') from None
        offers=self.record.get('policy_feedback_offers',{})
        if not isinstance(events,list) or not events:raise BridgeError('unknown_feedback_offer')
        for event in events:
            offer=offers.get(event.get('feedback_id') if isinstance(event,dict) else None)
            if not offer or offer['session_id']!=body['session_id'] or offer.get('message')!=feedback:
                raise BridgeError('unknown_feedback_offer')


def bridge(record):
    admission = record.get('admission')
    if not admission:
        raise BridgeError('execution_not_initialized')
    with admission.lock:
        if 'bridge' not in record:
            record['bridge'] = Bridge(admission.connect, Provider(record), admission.lock)
        return record['bridge']
