"""Install an experiment-only argv path for the authenticated noninteractive make test."""
import json
from trial_io import CASE, docker, mount, put, digest


def mounts(out,arm,image,raw_policy,task):
    case = CASE
    status_mode=arm=="argv-status-repair" or arm.startswith("trace-expand-")
    if arm!="argv-repair" and not status_mode:return []
    raw=json.loads(raw_policy.read_bytes())
    if (case!="make-missing-include-file" or "/usr/bin/make" not in raw["execute"]
            or "make test" not in (task/"instruction.md").read_text(encoding="utf-8")):
        raise ValueError("typed verification is not authorized for this trial")
    find="""from pathlib import Path
for p in Path('/opt/openclaw/dist').glob('*.js'):
    if 'const spawnSpec = (() => {' in p.read_text(errors='ignore') and 'const childArgv = [' in p.read_text(errors='ignore'):
        print(p)
"""
    paths=docker("run","--rm","--network","none","--cap-drop","ALL","--entrypoint",
                       "python3",image,"-ISc",find).stdout.splitlines()
    if not paths:raise ValueError("pinned runtime has no matching execution backend")
    temp=docker("create","--network","none",image).stdout.strip()
    edits={}
    args=[]
    dest=out/"typed-runtime"
    dest.mkdir()
    before="\t\tconst { shell, args: shellArgs } = getShellConfig();\n\t\tconst childArgv = ["
    step="""        if (opts.workdir === "/home/pyproject" && [
            "make test", "/usr/bin/make test", "cd /home/pyproject && make test",
            "cd /home/pyproject && /usr/bin/make test"
        ].includes(execCommand.trim())) {
            return {mode: "child", argv: ["/usr/bin/make","test"], env: shellRuntimeEnv, stdinMode: "pipe-closed"};
        }
"""
    if status_mode:
        step=r'''        if (opts.workdir === "/home/pyproject") {
            const request = execCommand.trim().match(/^(?:cd \/home\/pyproject && )?(?:\/usr\/bin\/)?make test(?:;\s*echo\s+(?:"((?:[A-Za-z_]+[=:])?)\$\?"|((?:[A-Za-z_]+[=:])?)\$\?))?$/);
            if (request) return {mode:"child", argv:["/usr/bin/make","test"], env:shellRuntimeEnv,
                stdinMode:"pipe-closed", statusEcho:request[1] ?? request[2]};
        }
'''
    try:
        for path in paths:
            local=dest/path.split("/")[-1]
            docker("cp",temp+":"+path,str(local))
            original=digest(local)
            source=local.read_text(encoding="utf-8")
            if source.count(before)!=1:raise ValueError("ambiguous backend patch in "+local.name)
            source=source.replace(before,step+before)
            if status_mode:
                receipt="const isShellFailure = exitCode === 126 || exitCode === 127;"
                if source.count(receipt)!=1: raise ValueError("ambiguous exit callback")
                source=source.replace(receipt,'if (isNormalExit && spawnSpec.statusEcho !== undefined) '
                    'handleStdout(Buffer.from("\\n" + spawnSpec.statusEcho + exitCode + "\\n"));\n\t\t'+receipt)
            if arm.startswith("trace-expand-foreground-"):
                markers={
                    'stdinMode:"pipe-closed", statusEcho:':'stdinMode:"pipe-closed", verification:true, statusEcho:',
                    'pid: session.pid ?? void 0,\n\t\tpromise,':'pid: session.pid ?? void 0,\n\t\tverification: spawnSpec.verification === true,\n\t\tpromise,',
                    'if (allowBackground && yieldWindow !== null) if (yieldWindow === 0)':
                      'if (!run.verification && allowBackground && yieldWindow !== null) if (yieldWindow === 0)'}
                for marker,change in markers.items():
                    if source.count(marker)!=1:raise ValueError("ambiguous foreground verification hook")
                    source=source.replace(marker,change)
            local.write_bytes(source.encode())
            args.extend(mount(local,path))
            edits[path]={"original_sha256":original,"trial_sha256":digest(local)}
    finally:
        docker("rm",temp)
    put(out/"typed-step.json",{"argv":["/usr/bin/make","test"],"cwd":"/home/pyproject",
            "case":case,"original_image":image,"effective_files":edits,"p0_modified":False})
    return args
