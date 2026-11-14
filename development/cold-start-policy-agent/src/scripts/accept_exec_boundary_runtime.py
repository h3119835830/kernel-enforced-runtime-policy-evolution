"""Privileged runtime-delta acceptance for an exec allowlist boundary.

The Agent root exists before the restrictive delta is appended.  This matches
the DSH application path and avoids treating the Agent root's own initial exec
as a task-tool decision.  Only synthetic /bin/true and /usr/bin/sleep probes are
used; no formal Broker or production DSH is contacted.
"""
import argparse
import copy
import hashlib
import json
import os
import platform
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


ROOT=Path(__file__).resolve().parents[1]


def wait_for(path,process,seconds=12):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if path.exists():return
        if process.poll() is not None:raise RuntimeError('ActPlane watch exited before publishing its control state')
        time.sleep(.05)
    raise TimeoutError('ActPlane control state did not appear')


def stop(process):
    if process.poll() is not None:return
    try:os.killpg(process.pid,signal.SIGINT)
    except ProcessLookupError:return
    try:process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid,signal.SIGTERM)
        process.wait(timeout=5)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',required=True)
    parser.add_argument('--engine',default='/opt/agentscope/actplane/target/release/actplane')
    args=parser.parse_args()
    import fcntl
    lock=open('/var/tmp/agentscope-template-runtime-acceptance.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX)
    if os.geteuid()!=0:raise SystemExit('root/CAP_BPF is required')
    engine=Path(args.engine).resolve(strict=True)
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    state=Path(tempfile.mkdtemp(prefix='as-exec-boundary-',dir='/var/tmp'));state.chmod(0o755)
    os.environ['AGENTSCOPE_STATE_DIR']=str(state/'state')
    for key in ('AGENTSCOPE_DB','AGENTSCOPE_TASK_ROOT','AGENTSCOPE_RUNTIME_DIR'):os.environ.pop(key,None)
    sys.path.insert(0,str(ROOT/'backend'))
    from agentscope_app import db
    from agentscope_app.instances import template_catalog as catalog,template_configurations as tc,template_versions
    db.init_db()
    with db.connect() as con:template_versions.init(con)
    owner=pwd.getpwnam('happy');uid,gid=owner.pw_uid,owner.pw_gid
    report={'schema':'agentscope.template-runtime-acceptance.v1',
            'scope':'Existing synthetic Agent root plus append-only runtime delta; /usr/bin/sleep and /bin/true only; no Broker, formal DSH, approval or production policy.',
            'binary_sha256':hashlib.sha256(engine.read_bytes()).hexdigest(),'kernel_release':platform.release(),
            'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'cases':[]}
    template=catalog.get('EXEC-ALLOWLIST',2)
    for effect in ('block','notify','kill'):
        home=state/effect;home.mkdir();os.chown(home,uid,gid);home.chmod(0o755)
        policy=home/'actplane.yaml'
        policy.write_text('version: 1\npolicy: |\n  source AGENT = exec "**"\n  rule noop:\n    notify exec "__actplane_never__" if AGENT\n    because "synthetic base"\n')
        agent_script=home/'agent.sh';request=home/'run-match';result_file=home/'result'
        delta_request=home/'apply-delta';delta_result=home/'delta-result';delta_file=home/'delta.dsl';domain_file=home/'domain'
        delta_stdout=home/'delta.out';delta_stderr=home/'delta.err'
        agent_script.write_text('#!/bin/sh\ntrap "exit 0" INT TERM\nwhile :; do\n  if [ -s "$3" ]; then\n    "$4" --policy "$5" control delta add --target-id "$(cat "$6")" --delta "$7" --approved-by synthetic-acceptance --approval-ref local-fixture --generated-by accept_exec_boundary_runtime.py > "$8" 2> "$9"\n    echo $? > "${10}"\n    : > "$3"\n  fi\n  if [ -s "$1" ]; then\n    /bin/true\n    echo $? > "$2"\n    : > "$1"\n  fi\n  /usr/bin/sleep 0.1\ndone\n')
        agent_script.chmod(0o755)
        for path in (policy,agent_script):os.chown(path,uid,gid)
        agent=subprocess.Popen([str(agent_script),str(request),str(result_file),str(delta_request),str(engine),str(policy),str(domain_file),
                                str(delta_file),str(delta_stdout),str(delta_stderr),str(delta_result)],cwd=home,user=uid,group=gid,
                               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        pin=Path('/sys/fs/bpf')/('as-exec-boundary-'+uuid.uuid4().hex)
        env={'PATH':'/usr/bin:/bin','HOME':owner.pw_dir,'SUDO_UID':str(uid),'SUDO_GID':str(gid),
             'ACTPLANE_ATTACH_PID':str(agent.pid),'ACTPLANE_BPF_PIN_ROOT':str(pin),'ACTPLANE_HOOK_PROFILE':'full',
             'ACTPLANE_RESERVE_OPEN_RULES':'1','ACTPLANE_RESERVE_PATH_SUFFIX':'1','ACTPLANE_RESERVE_FILE_FLOW':'1'}
        watch_out=open(home/'watch.out','w');watch_err=open(home/'watch.err','w')
        watch=subprocess.Popen([str(engine),'--policy',str(policy),'watch'],cwd=home,env=env,stdin=subprocess.DEVNULL,
                               stdout=watch_out,stderr=watch_err,start_new_session=True)
        started=time.monotonic();checks=[]
        try:
            control=home/'.actplane/control.json';wait_for(control,watch)
            domain=json.loads(control.read_text())['parent_domain_id']
            time.sleep(.35);checks.append(agent.poll() is None)
            modified=copy.deepcopy(template);modified['effect']=effect
            normalized={'exception':'/usr/bin/sleep'}
            document,*_=tc.render_document(modified,normalized,'acceptance','任务程序边界','Synthetic runtime delta EXEC-ALLOWLIST')
            delta=document['original_dsl']
            delta_file.write_text(delta);domain_file.write_text(str(domain));delta_request.write_text('apply')
            for path in (delta_file,domain_file,delta_request):os.chown(path,uid,gid)
            deadline=time.monotonic()+15
            while time.monotonic()<deadline and not delta_result.exists() and agent.poll() is None:time.sleep(.05)
            added_returncode=int(delta_result.read_text().strip()) if delta_result.exists() else None
            checks.append(added_returncode==0)
            time.sleep(.35);checks.append(agent.poll() is None)
            request.write_text('run');os.chown(request,uid,gid)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and not result_file.exists() and agent.poll() is None:time.sleep(.05)
            result=int(result_file.read_text().strip()) if result_file.exists() else None
            event_paths=[path for path in [home/'.actplane/events.jsonl',*list((home/'.actplane/runs').glob('*/events.jsonl'))] if path.exists()]
            events=[json.loads(line) for path in event_paths for line in path.read_text().splitlines() if line.strip()]
            events=[item for item in events if item.get('event')=='taint_violation' and item.get('target')=='/bin/true']
            matched=[item for item in events if item.get('effect')==effect]
            checks.extend([bool(matched),all(item.get('rule',{}).get('name')=='config-acceptance' for item in matched)])
            if effect=='block':checks.extend([result==126,all(item.get('blocked') is True for item in matched),agent.poll() is None])
            elif effect=='notify':checks.extend([result==0,all(not item.get('blocked') and not item.get('killed') for item in matched),agent.poll() is None])
            else:checks.extend([result in (137,None),any(item.get('killed') is True for item in matched),agent.poll() is None])
            case={'id':'exec-allowlist-'+effect+'-runtime-delta','template_id':template['id'],'version':template['version'],
                  'effect':effect,'mode':'runtime-delta','operation':'exec','parameters':normalized,'dsl':delta,
                  'expected_match':True,'passed':all(checks),'checks':checks,'cli_exit':added_returncode,
                  'observations':[{'result':result,'agent_alive':agent.poll() is None}], 'kernel_events':matched,
                  'event_file_owners':[path.stat().st_uid for path in event_paths],
                  'seconds':round(time.monotonic()-started,3)}
            report['cases'].append(case)
            (out/(case['id']+'-stdout.txt')).write_text(delta_stdout.read_text() if delta_stdout.exists() else '')
            (out/(case['id']+'-stderr.txt')).write_text((delta_stderr.read_text() if delta_stderr.exists() else '')+(home/'watch.err').read_text())
            print(json.dumps({'id':case['id'],'passed':case['passed'],'events':len(matched)}),flush=True)
        finally:
            if agent.poll() is None:agent.terminate()
            try:agent.wait(timeout=3)
            except subprocess.TimeoutExpired:agent.kill();agent.wait()
            stop(watch);watch_out.close();watch_err.close()
            if pin.exists():
                if pin.parent!=Path('/sys/fs/bpf') or not pin.name.startswith('as-exec-boundary-'):raise RuntimeError('unsafe BPF pin cleanup target')
                shutil.rmtree(pin)
    report['pin_removed']=not any(Path('/sys/fs/bpf').glob('as-exec-boundary-*'))
    report['passed']=bool(report['cases']) and all(case['passed'] for case in report['cases']) and report['pin_removed']
    (out/'runtime-results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
    for path in out.iterdir():
        if path.is_file():os.chown(path,uid,gid)
    print(json.dumps({'passed':report['passed'],'cases':len(report['cases']),'output':str(out)}),flush=True)
    if not report['passed']:raise SystemExit(1)


if __name__=='__main__':main()
