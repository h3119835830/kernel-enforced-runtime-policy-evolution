from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from . import policy_evolution as evolution

router=APIRouter()

class Model(BaseModel):model_config=ConfigDict(extra='forbid')

class CandidateRequest(Model):
    expected_version:int=Field(ge=0)
    base_runtime_version:str=Field(min_length=8,max_length=80)
    operations:list[dict[str,Any]]=Field(min_length=1,max_length=100)
    request_key:str=Field(min_length=8,max_length=120)
    source:dict[str,Any]=Field(default_factory=dict)

class PolicyAgentCandidateRequest(Model):
    text:str=Field(min_length=1,max_length=3000)
    request_key:str=Field(min_length=8,max_length=120,pattern=r'^[a-zA-Z0-9-]+$')

class ActivationRequest(Model):
    expected_version:int=Field(ge=0)
    candidate_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    request_key:str=Field(min_length=8,max_length=120)

class VersionWrite(Model):
    expected_version:int=Field(ge=0)
    request_key:str=Field(min_length=8,max_length=120)
    actor:str=Field(default='已认证操作者',min_length=1,max_length=120)

class TraceVersionWrite(VersionWrite):
    trace_id:str=Field(min_length=8,max_length=80)

def invoke(fn,*args):
    try:return fn(*args)
    except (ValueError,RuntimeError) as error:raise HTTPException(409,str(error))
    except (OSError,TimeoutError):raise HTTPException(503,'ActPlane 控制连接不可达，全局执行保持暂停')

@router.get('/api/security/policy-state')
def state():return invoke(evolution.status)

@router.post('/api/security/policy-candidates')
def candidate(body:CandidateRequest):return invoke(evolution.create_candidate,body.model_dump())

@router.post('/api/security/policy-agent-candidates')
def agent_candidate(body:PolicyAgentCandidateRequest):
    from . import policy_evolution_agent
    return invoke(policy_evolution_agent.generate,body.model_dump())

@router.get('/api/security/policy-candidates/{ident}')
def candidate_detail(ident:str):return invoke(lambda: evolution.public_candidate(evolution._candidate(ident)))

@router.post('/api/security/policy-candidates/{ident}/activate')
def activate(ident:str,body:ActivationRequest):
    return invoke(evolution.activate_candidate,ident,body.model_dump())

@router.get('/api/security/policy-rollouts/{ident}')
def rollout(ident:str):return invoke(evolution.rollout_detail,ident)

@router.get('/api/security/policy-evolution')
def traces(limit:int=Query(100,ge=1,le=500)):return invoke(evolution.evolution,None,limit)

@router.get('/api/security/policy-evolution/{trace_id}')
def trace(trace_id:str):return invoke(evolution.evolution,trace_id)

@router.get('/api/security/policy-feedback')
def feedback_hooks(limit:int=Query(100,ge=1,le=500)):
    from . import policy_feedback
    return invoke(policy_feedback.list_hooks,limit)

@router.get('/api/security/policy-feedback/{hook_id}')
def feedback_hook(hook_id:str):
    from . import policy_feedback
    return invoke(policy_feedback.detail,hook_id)

@router.get('/api/security/baselines/{version_id}')
def baseline(version_id:str):return invoke(evolution.baseline_detail,version_id)

@router.post('/api/security/baselines/from-trace')
def baseline_from_trace(body:TraceVersionWrite):
    return invoke(evolution.baseline_from_trace,body.trace_id,body.model_dump())

@router.post('/api/security/baselines/{version_id}/activate')
def activate_baseline(version_id:str,body:VersionWrite):
    return invoke(evolution.activate_baseline,version_id,body.model_dump())

@router.post('/api/security/baselines/{version_id}/mark-original')
def mark_original(version_id:str,body:VersionWrite):
    return invoke(evolution.mark_original,version_id,body.model_dump())
