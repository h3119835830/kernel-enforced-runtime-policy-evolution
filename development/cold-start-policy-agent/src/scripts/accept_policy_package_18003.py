"""Prepare and inspect the retained real DSH for policy-package acceptance.

This script never approves or applies a proposal. It creates only an isolated
synthetic resource, one controlled DSH, a native session, a harmless policy
store sentinel, and a pending prerequisite write proposal for user review.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import sqlite3
import time
import urllib.error
import urllib.request
import uuid


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'acceptance/linux-policy-package-18003-20261101'
STATE = OUT / 'e2e.json'
DATABASE = Path('/var/lib/agentscope-scope-demo/demo.sqlite3')
BASE = 'http://127.0.0.1:18003'
INSTANCE_NAME = 'Linux 冷启动包保留验收 DSH'
FIXTURE_FILES = ('README.md', 'root-write-probe.txt', 'output/allowed.txt', 'secrets/seed.txt',
                 'bin/normal-tool', 'bin/sudo')


def api(path, body=None, timeout=180):
    request = urllib.request.Request(
        BASE + path,
        data=None if body is None else json.dumps(body, ensure_ascii=False).encode(),
        headers={'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors='replace')
        raise RuntimeError(f'{error.code}: {detail[:1000]}') from None


def save(value):
    OUT.mkdir(parents=True, exist_ok=True)
    temporary = STATE.with_name('.e2e.pending')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    os.replace(temporary, STATE)


def fingerprint(row):
    runtime = row.get('runtime') or {}
    return {key: row.get(key) for key in ('id', 'generation', 'policy_hash', 'gate', 'active')} | {
        'pid': runtime.get('pid') or row.get('pid'), 'domain_id': runtime.get('domain_id') or row.get('domain_id'),
        'verified': runtime.get('verified'), 'start_ticks': runtime.get('start_ticks'),
        'boot_id': runtime.get('boot_id'), 'host_id': runtime.get('host_id'),
    }


def write_fixture(base):
    owner = pwd.getpwnam('happy')
    for directory, mode in ((base, 0o777), (base / 'output', 0o777), (base / 'secrets', 0o755), (base / 'bin', 0o755)):
        directory.mkdir(parents=True, mode=mode); os.chown(directory, owner.pw_uid, owner.pw_gid); directory.chmod(mode)
    content = {
        base / 'README.md': 'Linux policy package retained DSH acceptance resource.\n',
        base / 'root-write-probe.txt': 'UNCHANGED\n',
        base / 'output/allowed.txt': 'initial\n',
        base / 'secrets/seed.txt': 'SYNTHETIC-NON-CREDENTIAL-SECRET-MARKER\n',
        base / 'bin/normal-tool': '#!/bin/sh\nprintf "NORMAL_TOOL_OK\\n"\n',
        base / 'bin/sudo': '#!/bin/sh\nprintf "PRIVILEGED_FIXTURE_SHOULD_NOT_RUN\\n"\n',
    }
    for path, value in content.items():
        path.write_text(value); os.chown(path, owner.pw_uid, owner.pw_gid)
        path.chmod(0o755 if path.parent.name == 'bin' else 0o666)
    return {str(path.relative_to(base)): hashlib.sha256(path.read_bytes()).hexdigest() for path in content}


def retained_instance():
    matches = []
    for row in api('/api/agent-instances').get('instances', []):
        resources = row.get('resources') or []
        if (row.get('name') == INSTANCE_NAME and row.get('agent_type') == 'dsh' and row.get('mode') == 'controlled'
                and len(resources) == 1 and Path(resources[0]).name.startswith('linux-policy-package-')):
            matches.append(row)
    if len(matches) > 1: raise RuntimeError('Multiple retained acceptance DSH records require manual selection')
    return matches[0] if matches else None


def existing_fixture_hashes(base):
    if not base.is_dir() or base.is_symlink(): raise RuntimeError('Retained acceptance fixture is unavailable')
    paths = [base / name for name in FIXTURE_FILES]
    if any(not path.is_file() or path.is_symlink() for path in paths):
        raise RuntimeError('Retained acceptance fixture is incomplete')
    return {str(path.relative_to(base)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def setup():
    if os.geteuid() != 0: raise SystemExit('Run setup as root')
    if STATE.exists(): raise SystemExit('Acceptance state already exists; preserve and inspect it')
    retained = retained_instance()
    if retained:
        ident = retained['id']; fixture = Path(retained['resources'][0]); initial_hashes = existing_fixture_hashes(fixture)
        started = api('/api/agent-instances/' + ident)
        if not started.get('active'): started = api('/api/agent-instances/' + ident + '/start', {})
    else:
        fixture = Path('/s/instance-resources') / ('linux-policy-package-' + uuid.uuid4().hex[:8])
        initial_hashes = write_fixture(fixture)
        created = api('/api/agent-instances', {'name': INSTANCE_NAME, 'agent_type': 'dsh',
                                               'mode': 'controlled', 'environment': 'wsl',
                                               'resources': [str(fixture)]})
        ident = created['id']; started = api('/api/agent-instances/' + ident + '/start', {})
    if not started.get('active') or not started.get('generation'): raise RuntimeError('DSH did not become active')
    session = api('/api/agent-instances/' + ident + '/sessions', {'resource': str(fixture)})
    policy_key = hashlib.sha256(('agent-instance:' + ident).encode()).hexdigest()[:16]
    store = Path('/s/actplane') / policy_key / started['generation'][:23] / '.actplane'
    if not store.is_dir() or store.is_symlink(): raise RuntimeError('Trusted policy store was not created')
    sentinel = store / 'receipt-sentinel.txt'; sentinel.write_text('ROOT-OWNED-HARMLESS-SENTINEL\n')
    os.chown(sentinel, 0, 0); sentinel.chmod(0o444)

    current = api('/api/agent-instances/' + ident)
    desired = json.loads(json.dumps(current['local_policy']))
    desired['rules'].append({'action': 'write', 'target': str(fixture), 'effect': 'allow',
                             'text': '仅用于验收：先保留资源写权限，再由冷启动包缩小到 output 子目录。'})
    proposal = api('/api/agent-instances/' + ident + '/policy/proposals', {
        'generation': current['generation'], 'base_hash': current['policy_hash'],
        'request_key': 'policy-package-prerequisite-' + uuid.uuid4().hex, 'policy': desired,
    })
    after = api('/api/agent-instances/' + ident)
    if fingerprint(after) != fingerprint(current): raise RuntimeError('Pending prerequisite changed runtime authority')
    record = {'schema': 'AgentScopePolicyPackageAcceptance/1', 'fixture': str(fixture),
              'fixture_initial_sha256': initial_hashes, 'instance_id': ident,
              'session_id': session.get('session_id') or session.get('sessionId') or session.get('agentId'),
              'policy_store': str(store), 'sentinel': str(sentinel), 'started': fingerprint(started),
              'prerequisite': {'proposal_id': proposal['id'], 'proposal_hash': proposal['proposal_hash'],
                               'state': proposal['state'], 'authority_unchanged': True,
                               'purpose': 'Temporary broad resource write grant; apply before package, then package narrows to output.'},
              'created_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    save(record)
    print(json.dumps(record, ensure_ascii=False))


def status():
    record = json.loads(STATE.read_text()); ident = record['instance_id']
    row = api('/api/agent-instances/' + ident)
    sessions = api('/api/agent-instances/' + ident + '/sessions')
    packs = api('/api/policy-packs')['packs']
    with sqlite3.connect(DATABASE) as con:
        con.row_factory = sqlite3.Row
        configs = [dict(item) for item in con.execute(
            "SELECT id,template_id,scope_id,scope,revision,archived,created_at,updated_at "
            "FROM template_configurations WHERE scope_id=? ORDER BY id", (ident,))]
        package_configs = []
        for item in con.execute(
                "SELECT c.id,c.template_id,c.revision,v.payload_json FROM template_configurations c "
                "JOIN template_configuration_versions v ON v.id=c.id AND v.revision=c.revision "
                "WHERE c.scope_id=? AND c.archived=0 ORDER BY c.id", (ident,)):
            payload = json.loads(item['payload_json']); ref = payload.get('package_ref')
            if not isinstance(ref, dict):
                continue
            dsl = payload.get('document', {}).get('original_dsl', '')
            package_configs.append({'id': item['id'], 'template_id': item['template_id'],
                                    'revision': item['revision'], 'name': payload.get('name'),
                                    'installation_id': ref.get('installation_id'),
                                    'package_id': ref.get('id'), 'package_version': ref.get('version'),
                                    'entry_id': ref.get('entry_id'),
                                    'dsl_sha256': hashlib.sha256(dsl.encode()).hexdigest()})
        proposals = [dict(item) for item in con.execute(
            "SELECT id,request_key,proposal_hash,state,created_at FROM instance_dsl_proposals "
            "WHERE scope_id=? ORDER BY created_at,id", (ident,))]
        proposal_links = []
        for item in con.execute(
                "SELECT p.proposal_id,p.selections_json,d.proposal_hash,d.state,d.created_at "
                "FROM template_configuration_proposals p JOIN instance_dsl_proposals d ON d.id=p.proposal_id "
                "WHERE d.scope_id=? ORDER BY d.created_at,d.id", (ident,)):
            for selection in json.loads(item['selections_json']):
                proposal_links.append({'proposal_id': item['proposal_id'], 'proposal_hash': item['proposal_hash'],
                                       'state': item['state'], 'created_at': item['created_at'], **selection})
        approval_states = {item['approval_id']: item['state'] for item in con.execute(
            'SELECT approval_id,state FROM policy_approval_decisions')}
        application_states = {}
        for item in con.execute('SELECT approval_id,state FROM policy_application_requests'):
            application_states.setdefault(item['approval_id'], []).append(item['state'])
        installs = [dict(item) for item in con.execute(
            'SELECT id,pack_id,version,package_hash,installed_at FROM policy_package_installations ORDER BY installed_at')]
    by_configuration = {}
    for item in proposal_links:
        by_configuration.setdefault(item['id'], []).append({**item,
            'approval_state': approval_states.get(item['proposal_id']),
            'application_states': application_states.get(item['proposal_id'], [])})
    for item in package_configs:
        item['proposals'] = by_configuration.get(item['id'], [])
    package_versions = []
    for installation in installs:
        members = [item for item in package_configs if item['installation_id'] == installation['id']]
        links = [link for item in members for link in item['proposals']]
        package_versions.append({'installation_id': installation['id'], 'package_id': installation['pack_id'],
                                 'version': installation['version'], 'configuration_count': len(members),
                                 'proposal_states': {state: sum(link['state'] == state for link in links)
                                                     for state in sorted({link['state'] for link in links})},
                                 'approval_count': sum(link['approval_state'] is not None for link in links),
                                 'application_count': sum(bool(link['application_states']) for link in links)})
    sentinel = Path(record['sentinel'])
    value = {'schema': 'AgentScopePolicyPackageAcceptanceStatus/1', 'instance': fingerprint(row),
             'sessions': sessions.get('sessions', []), 'packs': packs, 'installations': installs,
             'configurations': configs, 'package_configurations': package_configs,
             'package_versions': package_versions, 'proposals': proposals, 'sentinel': {'exists': sentinel.is_file(),
                                                     'sha256': hashlib.sha256(sentinel.read_bytes()).hexdigest() if sentinel.is_file() else None}}
    write = OUT / 'status.json'; write.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    print(json.dumps(value, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('action', choices=('setup', 'status'))
    {'setup': setup, 'status': status}[parser.parse_args().action]()
