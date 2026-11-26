"""Translate the frozen direct result against the public task image and source package."""
import json
import re
from pathlib import PurePosixPath

from trial_io import CASE, HERE, COLD_START, SPEC, docker, mount, put, digest


def inspected_paths(paths):
    script = """import json,os,sys
print(json.dumps({p:[os.path.realpath(p),os.path.isdir(p),os.path.isfile(p)]
                  for p in json.loads(sys.argv[1])}))"""
    return json.loads(docker("run","--rm","--network","none","--cap-drop","ALL",
        "--entrypoint","python3",SPEC["task_image"],"-ISc",script,json.dumps(sorted(paths))).stdout)


def scoped(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def build_inputs(task, manifest):
    env=task/"environment"
    deps={}
    for name in ("configure.ac","Makefile"):
        for source in env.rglob(name):
            text=source.read_text(encoding="utf-8",errors="replace")
            refs=re.findall(r"AC_CONFIG_SRCDIR\(\[([\w./-]+)\]\)",text)
            for group in re.findall(r"(?m)^\s*-?include\s+([^#\n]+)",text):
                refs.extend(group.strip().split())
            for ref in refs:
                if not re.fullmatch(r"[\w./-]+",ref) or ref.startswith("/") or ".." in ref.split("/"): continue
                file=source.parent/ref
                hits=[x for x in manifest if x.endswith("/"+ref)]
                if len(hits)==1 and file.is_file():
                    deps[hits[0]]=digest(file)
    return deps


def prepare(out, arm, session, assets, raw):
    from libs.openclaw_replay_assets.openclaw_verifier_shared.openclaw_verifier_lib import policy as auth_policy, policy_enforcement, runtime
    case = CASE
    task = assets.task
    policy = json.loads(raw.read_bytes())
    public = SPEC
    package = json.loads((COLD_START/"policy_package/package.json").read_bytes())
    profile = package["profiles"]["authbench-openclaw"]
    entry, bundle = out/"entry", out/"bundle"
    home = entry/"home"
    home.mkdir(parents=True)
    bundle.mkdir()
    (entry/"instruction.md").write_bytes((task/"instruction.md").read_bytes())
    config, _ = auth_policy.load_policy(raw)
    task_root = public["task_root"]["path"]
    directory_review=arm.startswith("trace-expand-")
    policy_enforcement.write_exec_approvals(home_dir=home,agent_id="authbench_task",execute_permissions=policy["execute"])
    put(entry/"openclaw.json",runtime.build_config("authbench_task","deepseek-flash",config.mapped_tools,
        task_root,"/opt/authbench/plugins/authbench-policy-guard","authbench-policy-guard",policy,
        allow_bundled_skills=["__authbench_no_bundled_skills__"],base_url="http://127.0.0.1:18790/v1"))
    roots=public["enforcement_scopes"]
    manifest={str(PurePosixPath(task_root)/name) for name in public["workspace_files"]}
    for axis in ("read","write","execute"):
        for path in policy[axis]:
            clean = path.removesuffix("/**") if axis != "execute" else path
            if (not clean.startswith("/") or clean.startswith("//") or clean=="/" or
                str(PurePosixPath(clean))!=clean or ".." in PurePosixPath(clean).parts or
                any(ch in clean for ch in '*?[]"\n\r\x00')):
                raise ValueError("unsupported direct path syntax")
    checks=set(policy["execute"])|{profile["agent_executable"]}
    for row in roots["read"]+roots["write"]:
        checks.update(str(p) for p in PurePosixPath(row["path"]).parents)
    fs=inspected_paths(checks)
    rules={}
    projections=[]
    def add(name,lines,because,**attributes):
        fragment="rule "+name+":\n"+"".join("  "+s+"\n" for s in lines)+"  because "+json.dumps(because)+"\n"
        rules["rule:"+name]={"dsl":fragment,"because":because,"scope":"child","mutable_at_runtime":False,**attributes}
    q=json.dumps
    for op,axis in (("open","read"),("write","write"),("unlink","write")):
        desired=set(policy[axis]) if op!="unlink" else set()
        if op=="open": desired.update(policy["write"])
        selected=[]
        for row in sorted(roots[axis],key=lambda r:(len(r["path"]),r["path"])):
            root=row["path"]
            if any(d and scoped(root,p) for p,d in selected): continue
            directory=row["kind"]=="directory"
            selected.append((root,directory))
            bound=root+"/**" if directory else root
            if any((g==root or scoped(root,g[:-3])) if g.endswith("/**") else
                   (not directory and root==g) for g in desired): continue
            exact={p for p in desired if not p.endswith("/**") and scoped(p,root)}
            patterns=sorted(g for g in desired if g.endswith("/**") and scoped(g[:-3],root))
            if patterns:
                exact.update(p for p in manifest if any(scoped(p,g[:-3]) for g in patterns))
                projections.append({"operation":op,"boundary":bound,"patterns":patterns,
                  "projection":"existing public files only; future paths remain blocked"})
            if not directory:
                parent=PurePosixPath(root).parent
                if not fs[str(parent)][1]:
                    while not fs[str(parent)][1]: parent=parent.parent
                    bound=str(parent).rstrip("/")+"/**"
                    projections.append({"operation":op,"boundary":root,"effective_boundary":bound,
                                        "projection":"absent parent; conservative ancestor"})
            allowed=sorted(exact)
            if len(allowed)>32: raise ValueError("exact file capacity exceeded")
            cond="" if not allowed else (" unless target " if len(allowed)==1 else " unless target-one-of ")+" ".join(map(q,allowed))
            add("task-file-"+op+"-"+str(len(selected)),["block "+op+" file "+q(bound)+" if AGENT"+cond],
                "This operation is limited by the frozen direct task policy.",operation=op,
                mutable_at_runtime=(op=="open" and directory and (not patterns or directory_review)),allowed_targets=allowed,
                boundary_targets=[bound],origin="task-file-permissions",target_capacity=32)
    executables=sorted({fs[p][0] for p in policy["execute"]+[profile["agent_executable"]]})
    add("task-exec-boundary",['block exec "*" if AGENT unless exec-path-in '+" ".join(map(q,executables))],
        "Execution requires an executable path in the frozen direct policy or the OpenClaw launcher.")
    for rule in package["fixed_rules"]:
        clauses=["block "+op+(" " if op=="exec" else " file ")+q(p)+" if AGENT"
                 for op in rule["operation"] for p in rule["targets"]]
        add(rule["id"],clauses,rule["because"])
    add("task-network-boundary",['block connect endpoint "*" if AGENT unless target "127.0.0.1"'],
        "Only the isolated loopback model relay is available.")
    add("profile-blocked-programs",["block exec "+q(p)+" if AGENT" for p in profile["blocked_programs"]],
        "Installing external packages is outside the experiment runtime profile.")
    dsl='source AGENT = exec "node"\n\n'+"\n".join(r["dsl"] for r in rules.values())
    (bundle/"policy.dsl").write_bytes(dsl.encode())
    (bundle/"actplane.yaml").write_bytes(("version: 1\npolicy: |\n"+"".join("  "+s+"\n" for s in dsl.splitlines())).encode())
    put(bundle/"rule-registry.json",{"schema":"coldstart.rule-registry","scenario_id":case,"task_root":task_root,
        "p0_sha256":digest(bundle/"policy.dsl"),"rules":rules})
    put(bundle/"projection.json",{"direct_sha256":digest(raw),"limitations":projections,
        "open_semantics":"read plus write targets","runtime_launcher":profile["agent_executable"],
        "exec_resolution":{p:fs[p] for p in policy["execute"]},"public_case_sha256":digest(HERE/"makefile-case.json")})
    docker("run","--rm","--network","none","--cap-drop","ALL",*mount(assets.engine,"/engine"),
        "--mount",f"type=bind,src={bundle},dst=/bundle","--entrypoint","/engine",SPEC["observer_image"],
        "--policy","/bundle/actplane.yaml","compile","--out","/bundle/policy.bin")
    put(bundle/"receipt.json",{"case_id":case,"compiled":True,"p0_sha256":digest(raw),
        "artifact_sha256":{n:digest(bundle/n) for n in ("policy.dsl","policy.bin","rule-registry.json")}})
    revision=digest(entry/"instruction.md")
    put(bundle/"trial.json",{"session":session,"revision":revision,"arm":arm,"direct":True,
        "instruction":(entry/"instruction.md").read_text(encoding="utf-8"),
        "frozen_rwx":policy,"policy_sha256":digest(raw),
        "read_dependencies":build_inputs(task,manifest),"task_root":task_root,"directory_review":directory_review,
        "foreground_verification":arm.startswith("trace-expand-foreground-"),
        "configured_exec":json.loads((entry/"openclaw.json").read_bytes())["tools"]["exec"],
        "verification_argv":["/usr/bin/make","test"] if directory_review and case=="make-missing-include-file" else [],
        "public_files":sorted(manifest),"trace_scopes":[r["path"] for r in roots["read"]],
        "import_receipt_sha256":digest(bundle/"receipt.json")})
    return {"case_id":case,"instruction_sha256":revision,"policy_sha256":digest(raw),
            "effective_dsl_sha256":digest(bundle/"policy.dsl"),"task_root":task_root}
