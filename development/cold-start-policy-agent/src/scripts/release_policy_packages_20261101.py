"""Guarded candidate and reversible 18003 release for policy packages.

The release keeps the active API/Broker trees as the baseline, overlays the
committed package lifecycle files plus a closed controlled-instance Broker
runtime bundle, and serves the newly built immutable UI.  It never approves or
applies a policy and never deletes an Agent workspace.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
import uuid

from deploy_policy_semantics import files, listeners, service, sha


SOURCE = Path(__file__).resolve().parents[1]
OUT = SOURCE / 'acceptance/linux-coldstart-v4-release-20261103'
STATE = Path('/var/lib/agentscope-scope-demo')
PYTHON = '/opt/agentscope/.venv/bin/python'
UNITS = {'api': 'agentscope-scope-demo-api.service', 'broker': 'agentscope-scope-demo-broker.service'}
DROP_NAME = 'zzzzzzzzz-linux-coldstart-v4-20261103.conf'
PI_POLICY_DEPENDENCIES = Path('/opt/agentscope/integrations/pi-policy-tools/node_modules')
DSL_RUNTIME_BINARIES = ('agentscope-dsl-adapter', 'agentscope-match-preview')
CANDIDATE_GETS = ()
OVERLAYS = {
    'api': (
        'backend/agentscope_app/instances/coldstart_template_runtime_acceptance.json',
        'backend/agentscope_app/instances/coldstart_v3_template_runtime_acceptance.json',
        'backend/agentscope_app/instances/configuration_approvals.py',
        'backend/agentscope_app/instances/pi_provider.py',
        'backend/agentscope_app/instances/policy_package_agent.py',
        'backend/agentscope_app/instances/policy_package_schema_v1.json',
        'backend/agentscope_app/instances/policy_packs.py',
        'backend/agentscope_app/instances/policy_packs/linux-task-coldstart-v2.json',
        'backend/agentscope_app/instances/policy_packs/linux-task-coldstart-v3.json',
        'backend/agentscope_app/instances/policy_packs/linux-task-coldstart-v4.json',
        'backend/agentscope_app/instances/system_policy_catalog.json',
        'backend/agentscope_app/instances/template_catalog.py',
        'backend/agentscope_app/instances/template_configurations.py',
        'backend/agentscope_app/instances/template_descriptions.json',
        'backend/agentscope_app/instances/template_support.py',
        'backend/agentscope_app/instances/templates_api.py',
        'integrations/pi-policy-tools/skills/coldstart-parameterization/SKILL.md',
        'scripts/scope_service.py',
    ),
    # Keep the privileged controlled-instance runtime and its repository-local
    # dependencies from one source revision.  Copying only instance_runtime.py
    # previously left dsl_documents.py at an older contract in the Broker plane:
    # API-created ``not_recorded`` metadata then failed only after submission.
    'broker': (
        'backend/agent_bridge_protocol.py',
        'backend/dsl_documents.py',
        'backend/agentscope_app/instances/launch.py',
        'backend/agentscope_app/instances/mapping.py',
        'backend/agentscope_app/instances/policy.py',
        'backend/agentscope_app/instances/resource_views.py',
        'backend/agentscope_app/services/policy_normalization.py',
        'backend/agentscope_app/workspaces/broker_instances.py',
        'backend/broker/instance_control_anchor.py',
        'backend/broker/instance_policy_updates.py',
        'backend/broker/instance_runner.py',
        'backend/broker/instance_runtime.py',
        'backend/broker/instance_supervision.py',
        'backend/broker/main.py',
        'backend/broker/policy_capabilities.py',
        'backend/broker/resource_view_mounts.py',
        'backend/broker/terminal_relay.py',
        'scripts/scope_service.py',
    ),
}
AUTHORITY_TABLES = (
    'agent_instances', 'template_configurations', 'template_configuration_versions',
    'instance_dsl_scopes', 'instance_dsl_proposals', 'policy_approval_decisions',
    'policy_application_requests', 'system_security_policy',
)


def require(value, message):
    if not value:
        raise RuntimeError(message)


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name('.' + path.name + '.pending')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    os.replace(temporary, path)


def git(*args):
    root = subprocess.check_output(['wslpath', '-w', str(SOURCE)], text=True).strip()
    return subprocess.check_output(['git.exe', '-C', root, *args], stderr=subprocess.DEVNULL)


def normalized(value):
    return value.replace(b'\r\n', b'\n')


def api(base, path, body=None, timeout=20):
    request = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body, ensure_ascii=False).encode(),
        headers={'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors='replace')
        raise RuntimeError(f'{error.code}: {detail[:500]}') from None


def timed_api(base, path, body=None, timeout=20):
    started = time.perf_counter()
    value = api(base, path, body, timeout)
    return value, round((time.perf_counter() - started) * 1000, 2)


def authority_hashes(database=STATE / 'demo.sqlite3'):
    result = {}
    with sqlite3.connect('file:' + str(database) + '?mode=ro', uri=True) as con:
        for table in AUTHORITY_TABLES:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                continue
            rows = con.execute('SELECT * FROM ' + table + ' ORDER BY 1').fetchall()
            raw = json.dumps(rows, ensure_ascii=False, sort_keys=True, default=str).encode()
            result[table] = {'count': len(rows), 'sha256': hashlib.sha256(raw).hexdigest()}
    return result


def active_instances():
    rows = api('http://127.0.0.1:18003', '/api/agent-instances')['instances']
    return [row['id'] for row in rows if row.get('mode') == 'controlled' and row.get('active')]


def idle():
    require(not active_instances(), 'A controlled Agent is active; postpone the release')
    queries = (
        "SELECT 1 FROM template_configuration_requests WHERE state='running'",
        "SELECT 1 FROM policy_application_requests WHERE state IN ('running','applying')",
        "SELECT 1 FROM policy_approval_decisions WHERE state IN ('applying','pause_unverified')",
        "SELECT 1 FROM system_security_policy WHERE phase!='ready'",
        "SELECT 1 FROM managed_jobs WHERE status IN ('queued','running')",
    )
    with sqlite3.connect('file:' + str(STATE / 'demo.sqlite3') + '?mode=ro', uri=True) as con:
        for query in queries:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (query.split()[3],)).fetchone():
                require(con.execute(query).fetchone() is None, 'In-flight work; postpone release: ' + query)


def release_manifest():
    return json.loads((OUT / 'release.json').read_text())


def prepare():
    require(os.geteuid() == 0, 'Root release context required')
    require((SOURCE / 'frontend/dist/index.html').is_file(), 'Run the frontend production build first')
    idle()
    current = {role: service(unit) for role, unit in UNITS.items()}
    require(all(value['MainPID'] != '0' for value in current.values()), '18003 services must be active')
    revision = git('rev-parse', 'HEAD').decode().strip()
    for names in OVERLAYS.values():
        for name in names:
            require(normalized((SOURCE / name).read_bytes()) == normalized(git('show', revision + ':' + name)),
                    'Runtime overlay is not committed: ' + name)
    release = Path('/opt') / ('agentscope-policy-packages-' + time.strftime('%Y%m%d-%H%M%S'))
    require(not release.exists(), 'Release path already exists')
    release.mkdir(mode=0o755)
    planes = {}
    for role, names in OVERLAYS.items():
        live = Path(current[role]['WorkingDirectory']); target = release / role
        for folder in ('backend', 'scripts', 'integrations', 'bin', 'dsh'):
            if (live / folder).exists():
                shutil.copytree(live / folder, target / folder, symlinks=True,
                                ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name in names:
            destination = target / name; destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / name, destination); destination.chmod(0o644)
        if role == 'api':
            require((PI_POLICY_DEPENDENCIES / '@earendil-works/pi-coding-agent/package.json').is_file(),
                    'Pinned Policy Agent dependencies are unavailable')
            dependency_target = target / 'integrations/pi-policy-tools/node_modules'
            if not (dependency_target / '@earendil-works/pi-coding-agent/package.json').is_file():
                shutil.copytree(PI_POLICY_DEPENDENCIES, dependency_target, symlinks=True)
        binary_target = target / 'backend/dsl-adapter/target/release'
        binary_target.mkdir(parents=True, exist_ok=True)
        for binary in DSL_RUNTIME_BINARIES:
            source_binary = SOURCE / 'backend/dsl-adapter/target/release' / binary
            require(source_binary.is_file(), 'Pinned DSL runtime binary is unavailable: ' + binary)
            shutil.copy2(source_binary, binary_target / binary)
            (binary_target / binary).chmod(0o755)
        subprocess.run([PYTHON, '-m', 'compileall', '-q', str(target / 'backend')], check=True)
        planes[role] = {'baseline': str(live), 'target': str(target),
                        'overlays': {name: sha(target / name) for name in names},
                        'files': files(target)}
    shutil.copytree(SOURCE / 'frontend/dist', release / 'frontend/dist')
    actplane = STATE / 'bin/actplane'; capabilities = actplane.with_name(actplane.name + '.capabilities.json')
    require(capabilities.is_file(), 'ActPlane capability attestation is unavailable')
    manifest = {
        'schema': 'AgentScopePolicyPackageRelease/1', 'release': str(release),
        'source_commit': revision, 'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'services': current, 'planes': planes, 'frontend': files(release / 'frontend/dist'),
        'actplane': {'path': str(actplane), 'sha256': sha(actplane),
                     'capabilities_path': str(capabilities), 'capabilities_sha256': sha(capabilities)},
        'authority': authority_hashes(), 'listeners': listeners(),
        'ui_before': files(STATE / 'ui'),
        'old_drops': {role: ((Path('/etc/systemd/system') / (unit + '.d') / DROP_NAME).read_text()
                            if (Path('/etc/systemd/system') / (unit + '.d') / DROP_NAME).exists() else None)
                      for role, unit in UNITS.items()},
    }
    write(release / 'release-manifest.json', manifest); write(OUT / 'release.json', manifest)
    print(json.dumps({'prepared': str(release), 'source_commit': revision,
                      'actplane_sha256': manifest['actplane']['sha256']}, ensure_ascii=False))


def free_port():
    for port in range(18103, 18120):
        with socket.socket() as probe:
            try: probe.bind(('127.0.0.1', port))
            except OSError: continue
        return port
    raise RuntimeError('No free candidate port in 18103-18119')


def broker_call(path, message, timeout=10):
    code = ('import json,socket,sys\n'
            's=socket.socket(socket.AF_UNIX);s.settimeout(float(sys.argv[2]));s.connect(sys.argv[1])\n'
            's.sendall(sys.stdin.buffer.read()+b"\\n")\n'
            'raw=s.makefile("rb").readline(2000001)\n'
            'assert raw and len(raw)<=2000000\n'
            'sys.stdout.buffer.write(raw)\n')
    user = pwd.getpwnam('agentscope-api')
    def demote():
        os.initgroups(user.pw_name, user.pw_gid); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
    response = subprocess.run([PYTHON, '-c', code, str(path), str(timeout)], capture_output=True, text=True,
                              input=json.dumps(message, ensure_ascii=False),
                              timeout=timeout, preexec_fn=demote)
    require(response.returncode == 0, 'Candidate Broker transport failed: ' + response.stderr[-300:])
    value = json.loads(response.stdout)
    require(value.get('ok'), 'Candidate Broker call failed: ' + json.dumps(value, ensure_ascii=False))
    return value['result']


def broker_health(path):
    value = broker_call(path, {'action': 'health'}, timeout=5)
    require(value.get('available'), 'Candidate Broker health failed: ' + json.dumps(value, ensure_ascii=False))
    return value


def wait_for(check, seconds=20):
    deadline = time.monotonic() + seconds; error = None
    while time.monotonic() < deadline:
        try: return check()
        except Exception as caught:
            error = caught; time.sleep(.2)
    raise RuntimeError('Candidate readiness timed out: ' + str(error))


def candidate():
    require(os.geteuid() == 0, 'Root candidate context required')
    manifest = release_manifest(); release = Path(manifest['release'])
    require(files(release / 'frontend/dist') == manifest['frontend'], 'Candidate UI bytes changed')
    port = free_port(); name = release.name; state = Path('/var/lib') / (name + '-candidate')
    runtime = Path('/run') / (name + '-candidate'); task_root = state / 'resources'
    # Keep the eventual /<instance-hash>/<generation>/.actplane path below
    # ActPlane's 63-byte literal limit while retaining a release-specific root.
    policy_workspace_root = Path('/s') / ('p0' + hashlib.sha256(name.encode()).hexdigest()[:4])
    compile_resource = task_root / 'package-compile'
    require(not state.exists() and not runtime.exists(), 'Candidate state already exists')
    api_user = pwd.getpwnam('agentscope-api')
    for directory in (state, task_root, compile_resource, state / 'policies', state / 'logs'):
        directory.mkdir(parents=True, exist_ok=True); os.chown(directory, api_user.pw_uid, api_user.pw_gid)
        directory.chmod(0o750)
    runtime.mkdir(mode=0o750); policy_workspace_root.mkdir(mode=0o750); socket_path = runtime / 'broker.sock'
    common = {key: value for key, value in os.environ.items()
              if not key.startswith('AGENTSCOPE_') and key not in ('ACTPLANE_BIN', 'DSH_BIN', 'DEEPSEEK_API_KEY')}
    common.update({
        'AGENTSCOPE_STATE_DIR': str(state), 'AGENTSCOPE_DB': str(state / 'candidate.sqlite3'),
        'AGENTSCOPE_TASK_ROOT': str(task_root), 'AGENTSCOPE_POLICY_DIR': str(state / 'policies'),
        'AGENTSCOPE_RESOURCE_ROOTS': json.dumps([str(task_root)]),
        'AGENTSCOPE_LOG_DIR': str(state / 'logs'), 'AGENTSCOPE_RUNTIME_DIR': str(runtime),
        'AGENTSCOPE_BROKER_SOCKET': str(socket_path), 'AGENTSCOPE_PUBLIC_URL': f'http://127.0.0.1:{port}',
        'AGENTSCOPE_POLICY_WORKSPACE_ROOT': str(policy_workspace_root),
        'AGENTSCOPE_SERVICE_HOME': str(state), 'AGENTSCOPE_UI_DIST': str(release / 'frontend/dist'),
        'AGENTSCOPE_DSH_HOME': str(state / 'dsh-home'), 'DSH_HOME': str(state / 'dsh-home'),
        'AGENTSCOPE_APP_USER': 'agentscope-api', 'AGENTSCOPE_AGENT_USER': 'agentscope-agent',
        'AGENTSCOPE_TASK_GROUP': 'agentscope-task',
        'ACTPLANE_BIN': manifest['actplane']['path'], 'ACTPLANE_BPF_PIN_ROOT': '/sys/fs/bpf/' + name + '-candidate',
        'AGENTSCOPE_SCOPE_WORKER': '0', 'AGENTSCOPE_INSTANCE_WORKER': '0', 'AGENTSCOPE_HISTORY_WORKER': '0',
        'AGENTSCOPE_RQ1_AUTO_IMPORT': '0', 'AGENTSCOPE_DEV_NO_AUTH': '1',
    })
    broker_env = {**common, 'PYTHONPATH': str(release / 'broker/backend')}
    api_env = {**common, 'PYTHONPATH': str(release / 'api/backend')}
    broker = subprocess.Popen([PYTHON, str(release / 'broker/backend/broker/main.py')], cwd=release / 'broker',
                              env=broker_env, stdout=open(state / 'broker.log', 'ab'), stderr=subprocess.STDOUT)
    server = None; result = {'schema': 'AgentScopePolicyPackageCandidate/1', 'passed': False, 'port': port,
                             'state': str(state), 'broker_pid': broker.pid}
    try:
        wait_for(lambda: broker_health(socket_path))
        def demote():
            os.initgroups(api_user.pw_name, api_user.pw_gid)
            os.setgid(api_user.pw_gid); os.setuid(api_user.pw_uid)
        server = subprocess.Popen([PYTHON, '-m', 'uvicorn', 'agentscope_app.main:app', '--host', '127.0.0.1',
                                   '--port', str(port), '--timeout-graceful-shutdown', '2'],
                                  cwd=release / 'api', env=api_env, preexec_fn=demote,
                                  stdout=open(state / 'api.log', 'ab'), stderr=subprocess.STDOUT)
        result['api_pid'] = server.pid; base = f'http://127.0.0.1:{port}'
        wait_for(lambda: api(base, '/api/health'))
        before, pack_read_ms = timed_api(base, '/api/policy-packs')
        templates, template_read_ms = timed_api(base, '/api/policy-templates')
        extra_gets = {path: api(base, path) for path in CANDIDATE_GETS}
        require(pack_read_ms < 5000 and template_read_ms < 5000,
                'Candidate read-only policy catalogue exceeded the 5 second contract')
        pack = next((item for item in before['packs']
                     if item['id'] == 'linux-task-coldstart' and item['version'] == 4), None)
        require(pack and pack['entry_count'] == 13 and len(pack.get('profiles', [])) == 6 and not pack['installed']
                and pack.get('parameterization_contract') == 'coldstart-parameterization/v2',
                'Candidate Linux cold-start v4 package directory is incorrect')
        source = {'pack_id': pack['id'], 'version': pack['version'], 'filename': None, 'content': None}
        preview = api(base, '/api/policy-package-imports/preview', source)
        installed = api(base, '/api/policy-package-imports', {**source, 'preview_hash': preview['preview_hash'],
                                                               'request_key': uuid.uuid4().hex})
        require(installed['installed'] and installed['entry_count'] == 13, 'Candidate package install failed')
        with sqlite3.connect(state / 'candidate.sqlite3') as con:
            counts = {'installations': con.execute('SELECT count(*) FROM policy_package_installations').fetchone()[0],
                      'configurations': con.execute('SELECT count(*) FROM template_configurations').fetchone()[0]}
        require(counts == {'installations': 1, 'configurations': 0}, 'Install created Agent configuration authority')
        planned_policy = {'rules': [], 'network': 'model_only'}
        planned_context = broker_call(socket_path, {
            'action': 'agent-instance-package-plan-context',
            'instance_id': 'instance-0000000000000001',
            'resources': [str(compile_resource)],
            'policy': planned_policy,
            'policy_hash': hashlib.sha256(json.dumps(planned_policy, sort_keys=True, ensure_ascii=False,
                                                     separators=(',', ':')).encode()).hexdigest(),
            'agent_type': 'dsh',
            'launch': None,
        })
        candidate_inventory = broker_call(socket_path, {'action': 'agent-instance-inventory'})
        require(planned_context.get('binding_stage') == 'pre_execution'
                and planned_context.get('policy_store_match') == 'instance-control-root'
                and planned_context.get('resources')
                and not any(item.get('id') == 'instance-0000000000000001'
                            for item in candidate_inventory.get('instances', [])),
                'Candidate Broker did not provide a static pre-execution P0 context')
        compile_result = broker_call(socket_path, {
            'action': 'agent-instance-dsl-compile',
            'instance_id': 'instance-0000000000000001',
            'resources': [str(compile_resource)],
            'policy': {'rules': [], 'network': 'model_only'},
            'agent_type': 'dsh',
            'launch': None,
            'dsl_documents': [{
                'id': 'candidate-not-recorded',
                'name': '候选发布 not_recorded 合同探针',
                'original_dsl': ('rule candidate-not-recorded:\n'
                                 '  block write file "/candidate/.actplane/**" if AGENT\n'
                                 '  because "Candidate release compile contract."'),
                'metadata': {'candidate-not-recorded': {
                    'statement': '候选发布应接受未记录上下文的固定模板策略。',
                    'context_requirement': 'not_recorded',
                    'context_reason': '',
                    'context_origin': 'not_recorded',
                }},
                'managed_identity': True,
                'scope_id': 'instance-0000000000000001',
            }],
        }, timeout=60)
        require(compile_result.get('compile', {}).get('ok') is True,
                'Candidate Broker did not return a successful ActPlane compile')
        require(compile_result.get('loaded') is False and len(compile_result.get('documents', [])) == 1,
                'Candidate compile probe changed load state or lost its document')
        capabilities = compile_result.get('execution_capabilities', {})
        require(capabilities.get('file_suffix') is True,
                'Candidate Broker lacks verified suffix path matching')
        require(len(compile_result.get('bundle_hash', '')) == 64 and len(compile_result.get('dsl_hash', '')) == 64,
                'Candidate compile probe did not return content identities')
        with urllib.request.urlopen(base + '/', timeout=5) as response: index = response.read()
        require(response.status == 200 and b'<div id="root"></div>' in index, 'Candidate UI is not served')
        result.update(passed=True, health=api(base, '/api/health'), broker=broker_health(socket_path),
                      package={'id': pack['id'], 'version': pack['version'],
                               'installation_id': installed['installation_id'],
                               'entry_count': installed['entry_count']}, database=counts,
                      read_only_catalogue={'policy_packs_ms': pack_read_ms,
                                           'policy_templates_ms': template_read_ms,
                                           'template_count': len(templates.get('templates', []))},
                      extra_gets=extra_gets,
                      pre_execution_context={'binding_stage': planned_context['binding_stage'],
                                             'policy_store_match': planned_context['policy_store_match'],
                                             'resource_count': len(planned_context['resources'])},
                      broker_compile={'bundle_hash': compile_result['bundle_hash'],
                                      'dsl_hash': compile_result['dsl_hash'], 'loaded': compile_result['loaded'],
                                      'document_count': len(compile_result['documents']),
                                      'compile_ok': compile_result['compile']['ok'],
                                      'context_requirement': 'not_recorded',
                                      'execution_capabilities': capabilities},
                      frontend_index_sha256=sha(release / 'frontend/dist/index.html'))
    finally:
        for process in (server, broker):
            if process and process.poll() is None:
                process.terminate()
        for process in (server, broker):
            if not process: continue
            try: process.wait(timeout=8)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
        write(state / 'candidate-result.json', result); write(OUT / 'candidate.json', result)
    print(json.dumps(result, ensure_ascii=False))


def drop_text(role, release):
    unit = UNITS[role]; target = release / role; timeout = '3' if role == 'api' else '8'
    return ('[Service]\nTimeoutStopSec=' + timeout + '\nWorkingDirectory=' + str(target) +
            '\nExecStart=\nExecStart=' + PYTHON + ' ' + str(target / 'scripts/scope_systemd_exec.py') + ' ' + role +
            '\nExecStartPost=\nExecStartPost=' + PYTHON + ' ' + str(target / 'scripts/scope_systemd_exec.py') + ' ' + role + '-ready\n')


def publish_ui(source, target):
    for name, digest in files(source).items():
        destination = target / name; destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists() and sha(destination) == digest: continue
        temporary = destination.with_name('.' + destination.name + '.policy-package')
        shutil.copyfile(source / name, temporary); os.replace(temporary, destination)


def publish():
    require(os.geteuid() == 0, 'Root publish context required')
    manifest = release_manifest(); release = Path(manifest['release'])
    candidate_result = json.loads((OUT / 'candidate.json').read_text())
    require(candidate_result.get('passed'), 'Candidate acceptance has not passed')
    idle()
    require(authority_hashes() == manifest['authority'], 'Policy or Agent authority changed after staging')
    require(files(release / 'frontend/dist') == manifest['frontend'], 'Release UI changed after candidate')
    for role in UNITS:
        require(files(release / role) == manifest['planes'][role]['files'], 'Release plane changed: ' + role)
        require(service(UNITS[role]) == manifest['services'][role], 'Live service changed after staging: ' + role)
    backup = STATE / 'release-backups' / release.name; require(not backup.exists(), 'Release backup already exists')
    backup.mkdir(parents=True, mode=0o700)
    result = {'schema': 'AgentScopePolicyPackageDeployment/1', 'published': False,
              'release': str(release), 'backup': str(backup)}
    subprocess.run(['systemctl', 'stop', UNITS['api'], UNITS['broker']], check=True, timeout=45)
    try:
        with sqlite3.connect(STATE / 'demo.sqlite3') as source, sqlite3.connect(backup / 'demo.sqlite3') as target:
            source.backup(target)
        (backup / 'demo.sqlite3').chmod(0o600); shutil.copytree(STATE / 'ui', backup / 'ui')
        for role, unit in UNITS.items():
            drop = Path('/etc/systemd/system') / (unit + '.d') / DROP_NAME
            require((drop.read_text() if drop.exists() else None) == manifest['old_drops'][role], 'Drop-in changed after staging')
            drop.parent.mkdir(exist_ok=True); drop.write_text(drop_text(role, release))
        publish_ui(release / 'frontend/dist', STATE / 'ui')
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
        subprocess.run(['systemctl', 'start', UNITS['broker'], UNITS['api']], check=True, timeout=60)
        health = api('http://127.0.0.1:18003', '/api/health')
        require(health.get('ok'), 'Published API health failed')
        extra_gets = {path: api('http://127.0.0.1:18003', path) for path in CANDIDATE_GETS}
        current = {role: service(unit) for role, unit in UNITS.items()}
        require(all(current[role]['WorkingDirectory'] == str(release / role) for role in UNITS), 'Published service pointer mismatch')
        require(authority_hashes() == manifest['authority'], 'Startup changed pre-existing authority records')
        directory, pack_read_ms = timed_api('http://127.0.0.1:18003', '/api/policy-packs')
        templates, template_read_ms = timed_api('http://127.0.0.1:18003', '/api/policy-templates')
        require(pack_read_ms < 5000 and template_read_ms < 5000,
                'Published read-only policy catalogue exceeded the 5 second contract')
        pack=next((item for item in directory['packs'] if item['id']=='linux-task-coldstart' and item['version']==4),None)
        require(pack and pack['entry_count'] == 13
                and pack.get('parameterization_contract') == 'coldstart-parameterization/v2',
                'Published package API is not current')
        result.update(published=True, health=health, services=current, package_entry_count=13,
                      package_version=4,
                      read_only_catalogue={'policy_packs_ms': pack_read_ms,
                                           'policy_templates_ms': template_read_ms,
                                           'template_count': len(templates.get('templates', []))},
                      extra_gets=extra_gets,
                      authority_preserved=True, frontend=files(STATE / 'ui'), actplane=manifest['actplane'])
    except BaseException as error:
        result['error'] = type(error).__name__ + ': ' + str(error)[:500]
        subprocess.run(['systemctl', 'stop', UNITS['api'], UNITS['broker']], timeout=45)
        for role, unit in UNITS.items():
            drop = Path('/etc/systemd/system') / (unit + '.d') / DROP_NAME
            if manifest['old_drops'][role] is None: drop.unlink(missing_ok=True)
            else: drop.write_text(manifest['old_drops'][role])
        shutil.copytree(backup / 'ui', STATE / 'ui', dirs_exist_ok=True)
        shutil.copyfile(backup / 'demo.sqlite3', STATE / 'demo.sqlite3')
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
        subprocess.run(['systemctl', 'start', UNITS['broker'], UNITS['api']], check=True, timeout=60)
        result['rolled_back'] = True
        raise
    finally:
        write(OUT / 'deployment.json', result)
    print(json.dumps(result, ensure_ascii=False))


def verify():
    manifest = release_manifest(); release = Path(manifest['release'])
    require(api('http://127.0.0.1:18003', '/api/health').get('ok'), 'Live API is unhealthy')
    require(sha(Path(manifest['actplane']['path'])) == manifest['actplane']['sha256'], 'ActPlane binary changed')
    require(sha(Path(manifest['actplane']['capabilities_path'])) == manifest['actplane']['capabilities_sha256'],
            'ActPlane capability attestation changed')
    current = {role: service(unit) for role, unit in UNITS.items()}
    require(all(current[role]['WorkingDirectory'] == str(release / role) for role in UNITS), 'Live release pointer mismatch')
    live_ui = files(STATE / 'ui')
    require(all(live_ui.get(name) == digest for name, digest in manifest['frontend'].items()),
            'Live UI differs from immutable release')
    for role in UNITS: require(files(release / role) == manifest['planes'][role]['files'], 'Release bytes changed: ' + role)
    directory, pack_read_ms = timed_api('http://127.0.0.1:18003', '/api/policy-packs')
    templates, template_read_ms = timed_api('http://127.0.0.1:18003', '/api/policy-templates')
    extra_gets = {path: api('http://127.0.0.1:18003', path) for path in CANDIDATE_GETS}
    require(pack_read_ms < 5000 and template_read_ms < 5000,
            'Verified read-only policy catalogue exceeded the 5 second contract')
    value = {'schema': 'AgentScopePolicyPackageProvenance/1', 'verified_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
             'release': str(release), 'source_commit': manifest['source_commit'], 'services': current,
             'frontend_sha256': sha(release / 'frontend/dist/index.html'), 'actplane': manifest['actplane'],
             'package_directory': directory['schema'],
             'read_only_catalogue': {'policy_packs_ms': pack_read_ms,
                                     'policy_templates_ms': template_read_ms,
                                     'template_count': len(templates.get('templates', []))},
             'extra_gets': extra_gets,
             'passed': True}
    write(OUT / 'provenance.json', value); print(json.dumps(value, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('action', choices=('prepare', 'candidate', 'publish', 'verify'))
    actions = {'prepare': prepare, 'candidate': candidate, 'publish': publish, 'verify': verify}
    actions[parser.parse_args().action]()
