"""Per-instance root-only ActPlane control anchor.

The root Broker can append an emergency restriction or stage/commit/query/abort
an immutable policy snapshot for this anchor's fixed child domain. Agent input
never becomes a command, executable, target domain, or output path.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import tempfile

SCHEMA='agentscope.control-anchor.v2'
LEGACY_SCHEMA='agentscope.control-anchor.v1'
SNAPSHOT_OPERATIONS={'snapshot-stage','snapshot-commit','snapshot-query','snapshot-abort'}

def _connect(record,body):
    path=Path(record['control_socket']);info=path.lstat();parent=path.parent.stat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077 or parent.st_uid!=0 or parent.st_mode&0o077:
        raise ValueError('策略控制通道身份不可信')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(9);client.connect(str(path))
        pid,uid,_=struct.unpack('3i',client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=0 or pid!=record['anchor'].pid:raise ValueError('策略控制锚点进程不匹配')
        client.sendall(json.dumps(body).encode()+b'\n');raw=b''
        while not raw.endswith(b'\n') and len(raw)<=131072:
            chunk=client.recv(65536)
            if not chunk:break
            raw+=chunk
        value=json.loads(raw)
        if not value.get('ok'):raise RuntimeError(value.get('error','可信策略控制未完成'))
        return value['output']

def request(record,delta,application_id):
    """Compatibility entry point for the monotonic emergency append layer."""
    protocol=record.get('control_anchor_protocol')
    if protocol not in (LEGACY_SCHEMA,SCHEMA):raise ValueError('当前实例需要先合并加载以启用可信策略控制')
    if protocol==LEGACY_SCHEMA:
        body={'schema':protocol,'generation':record['generation'],'application_id':application_id,'delta':delta}
    else:
        body={'schema':protocol,'generation':record['generation'],'operation':'append',
              'request_key':application_id,'delta':delta}
    return _connect(record,body)

def snapshot_request(record,operation,request_key,**fields):
    if record.get('control_anchor_protocol')!=SCHEMA:
        raise ValueError('此运行域由旧追加引擎启动，不能声明支持快照替换；请维护后重新启动')
    if operation not in SNAPSHOT_OPERATIONS:raise ValueError('Invalid snapshot operation')
    return _connect(record,{'schema':SCHEMA,'generation':record['generation'],
                            'operation':operation,'request_key':request_key,**fields})

def _expected_args(body):
    expected=body.get('expected')
    if not isinstance(expected,dict) or set(expected)!={'snapshot_id','epoch','append_rule_head','append_update_head'}:
        raise ValueError('Invalid snapshot expectation')
    values=[]
    for name,flag in (('snapshot_id','--expected-snapshot-id'),('epoch','--expected-epoch'),
                      ('append_rule_head','--expected-append-rule-head'),
                      ('append_update_head','--expected-append-update-head')):
        value=expected[name]
        if type(value) is not int or value<0:raise ValueError('Invalid snapshot expectation')
        values.extend([flag,str(value)])
    return values

def _run(binary,policy,args,timeout=8):
    completed=subprocess.run([str(binary),'--policy',str(policy),'control',*args],
        cwd=policy.parent,capture_output=True,text=True,timeout=timeout)
    result={'ok':completed.returncode==0,'output':completed.stdout.strip()}
    if completed.returncode:result['error']=(completed.stderr or completed.stdout)[-3000:]
    return result

def _execute_v2(binary,policy,domain,body):
    operation=body['operation']
    if operation=='append':
        delta=body.get('delta')
        if not isinstance(delta,str) or not 0<len(delta.encode())<=50000:raise ValueError('Invalid append request')
        return _run(binary,policy,['delta','add','--target-id',str(domain),'--delta-text',delta,
            '--approved-by','agentscope-operator','--approval-ref',body['request_key'],'--generated-by','agentscope'])
    if operation=='snapshot-query':
        return _run(binary,policy,['snapshot','query','--target-id',str(domain)])
    snapshot_id=body.get('snapshot_id')
    if type(snapshot_id) is not int or not 1<=snapshot_id<2**64:raise ValueError('Invalid snapshot id')
    if operation=='snapshot-abort':
        return _run(binary,policy,['snapshot','abort','--target-id',str(domain),'--snapshot-id',str(snapshot_id)])
    args=['snapshot',operation.removeprefix('snapshot-'),'--target-id',str(domain),
          '--snapshot-id',str(snapshot_id),*_expected_args(body)]
    if operation=='snapshot-stage':
        value=body.get('policy')
        if not isinstance(value,str) or not 0<len(value.encode())<=100000:raise ValueError('Invalid snapshot policy')
        fd,name=tempfile.mkstemp(prefix='agentscope-snapshot-',suffix='.ifc',dir=policy.parent)
        try:
            os.fchmod(fd,0o600)
            with os.fdopen(fd,'w') as output:output.write(value)
            args.extend(['--snapshot-policy',name,'--approved-by','agentscope-operator',
                         '--approval-ref',body['request_key'],'--generated-by','agentscope'])
            return _run(binary,policy,args,timeout=12)
        finally:
            Path(name).unlink(missing_ok=True)
    args.extend(['--approved-by','agentscope-operator','--approval-ref',body['request_key'],
                 '--generated-by','agentscope'])
    return _run(binary,policy,args)

def serve(path,binary,policy,domain,generation):
    if os.geteuid()!=0 or not re.fullmatch('[a-f0-9]{32}',generation) or not 1<=domain<2**32:raise ValueError('Invalid anchor identity')
    info=path.parent.stat()
    if info.st_uid!=0 or info.st_mode&0o077 or path.exists():raise ValueError('Unsafe anchor directory')
    cache={}
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(path));path.chmod(0o600);server.listen(4)
        while True:
            client,_=server.accept()
            with client:
                client.settimeout(13)
                try:
                    _,uid,_=struct.unpack('3i',client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=0:raise ValueError('Root Broker peer required')
                    raw=b''
                    while not raw.endswith(b'\n') and len(raw)<=131072:
                        chunk=client.recv(65536)
                        if not chunk:break
                        raw+=chunk
                    body=json.loads(raw)
                    if body.get('schema')==LEGACY_SCHEMA:
                        if set(body)!={'schema','generation','application_id','delta'}:
                            raise ValueError('Invalid legacy append request')
                        body={'schema':SCHEMA,'generation':body['generation'],'operation':'append',
                              'request_key':body['application_id'],'delta':body['delta']}
                    if body.get('schema')!=SCHEMA or body.get('generation')!=generation:
                        raise ValueError('Control generation mismatch')
                    operation=body.get('operation');ident=body.get('request_key')
                    if operation not in {'append',*SNAPSHOT_OPERATIONS} or not isinstance(ident,str) or not re.fullmatch('[a-f0-9]{32}',ident):
                        raise ValueError('Invalid policy control request')
                    fields={
                        'append':{'schema','generation','operation','request_key','delta'},
                        'snapshot-query':{'schema','generation','operation','request_key'},
                        'snapshot-abort':{'schema','generation','operation','request_key','snapshot_id'},
                        'snapshot-stage':{'schema','generation','operation','request_key','snapshot_id','expected','policy'},
                        'snapshot-commit':{'schema','generation','operation','request_key','snapshot_id','expected'},
                    }[operation]
                    if set(body)!=fields:raise ValueError('Invalid policy control request fields')
                    digest=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
                    key=(operation,ident)
                    if key in cache:
                        previous=cache[key]
                        if previous['hash']!=digest:raise ValueError('Policy request key already used for another delta or snapshot value')
                        result=previous['result']
                    else:
                        cache[key]={'hash':digest,'result':{'ok':False,'error':'Policy result uncertain; do not replay'}}
                        result=_execute_v2(binary,policy,domain,body)
                        cache[key]['result']=result
                    client.sendall(json.dumps(result).encode()+b'\n')
                except Exception as error:
                    try:client.sendall(json.dumps({'ok':False,'error':str(error)[:3000]}).encode()+b'\n')
                    except OSError:pass

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name in ('socket','binary','policy','generation'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--domain',required=True,type=int)
    args=parser.parse_args()
    serve(Path(args.socket),Path(args.binary),Path(args.policy),args.domain,args.generation)
