"""Install policy packages, then instantiate exact server-rendered drafts."""
import hashlib
import ipaddress
import json
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from .. import db
from ..broker_client import call as broker
from .policy import digest
from .system_policy import lifecycle
from . import template_catalog as catalog
from . import template_configurations as configurations
from .template_support import presentation


PACK_ROOT = Path(__file__).with_name('policy_packs')
SCHEMA_PATH = Path(__file__).with_name('policy_package_schema_v1.json')
TOP_KEYS={'schema','package','target','compatibility','policies','assistant_fillable','external_controls','projection_gaps'}
V3_TOP_KEYS=TOP_KEYS|{'parameterization','profiles'}
POLICY_KEYS={'id','name','description','template','event_model','requested_status','effect','operations','parameters','dsl'}
V3_POLICY_KEYS=POLICY_KEYS|{'parameter_source'}
SCHEMA='''
CREATE TABLE IF NOT EXISTS policy_package_installations(
 id TEXT PRIMARY KEY,pack_id TEXT NOT NULL,version INTEGER NOT NULL,package_hash TEXT NOT NULL,
 package_json TEXT NOT NULL,source_json TEXT NOT NULL,installed_at TEXT NOT NULL,UNIQUE(pack_id,version));
CREATE TABLE IF NOT EXISTS policy_package_requests(
 request_key TEXT PRIMARY KEY,request_hash TEXT NOT NULL,result_json TEXT,state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_package_parameterizations(
 id TEXT PRIMARY KEY,request_key TEXT NOT NULL UNIQUE,request_hash TEXT NOT NULL,installation_id TEXT NOT NULL,
 scope_id TEXT NOT NULL,state TEXT NOT NULL,context_json TEXT NOT NULL,task_json TEXT NOT NULL,
 proposal_json TEXT,proposal_hash TEXT,run_json TEXT,error TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
'''
PARAMETERIZATION_EXECUTOR=ThreadPoolExecutor(max_workers=2,thread_name_prefix='policy-package-parameterization')
PARAMETERIZATION_FUTURES={}
PARAMETERIZATION_LOCK=threading.RLock()


def init(con):
    con.executescript(SCHEMA)
    con.execute("UPDATE policy_package_requests SET state='failed' WHERE state='running'")
    con.execute("UPDATE policy_package_parameterizations SET state='failed',error='服务重启已中止未完成的分析',updated_at=? WHERE state IN ('queued','running')",(db.now(),))


def _text(value,label,limit):
    if not isinstance(value,str) or not value.strip() or len(value)>limit or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f]',value):
        raise ValueError('策略包的'+label+'不合法')
    return value.strip()


def _ident(value,label='标识'):
    if not isinstance(value,str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,79}',value):
        raise ValueError('策略包的'+label+'仅支持小写字母、数字和连字符')
    return value


def _event_model(template):
    return 'cross_event' if presentation(template)['event_type']=='跨事件' else 'single_event'


def validate(value):
    if not isinstance(value,dict) or value.get('schema')!='agentscope.policy-package/v1':
        raise ValueError('策略包必须使用 agentscope.policy-package/v1 且字段完整')
    metadata=value['package'];target=value['target'];compatibility=value['compatibility']
    if not isinstance(metadata,dict) or set(metadata)!={'id','version','name','description','source'}:
        raise ValueError('策略包元数据字段不完整')
    _ident(metadata['id'],'包标识')
    if type(metadata['version']) is not int or not 1<=metadata['version']<=1_000_000:raise ValueError('策略包版本不合法')
    if metadata['version']>4:raise ValueError('当前服务只支持策略包版本 1 至 4')
    v3=metadata['version']>=3
    if set(value)!=(V3_TOP_KEYS if v3 else TOP_KEYS):raise ValueError('策略包字段与版本合同不一致')
    for key,limit in [('name',120),('description',2000),('source',500)]:_text(metadata[key],key,limit)
    if target!={'os':'linux','scope':'agent'}:raise ValueError('当前只允许导入受控 Linux Agent 范围的策略包')
    if not isinstance(compatibility,dict) or set(compatibility)!={'identity','dsl','import_mode'} or compatibility!={'identity':'verified-managed-agent','dsl':'actplane-dsl/v1','import_mode':'template-child-drafts'}:
        raise ValueError('策略包兼容性合同不受支持')

    policies=value['policies']
    if not isinstance(policies,list) or not 1<=len(policies)<=32:raise ValueError('策略包须包含 1 至 32 条固定策略')
    seen=set()
    for item in policies:
        if not isinstance(item,dict) or set(item)!=(V3_POLICY_KEYS if v3 else POLICY_KEYS):raise ValueError('固定策略字段不完整')
        ident=_ident(item['id'],'策略标识')
        if ident in seen:raise ValueError('策略包包含重复策略标识')
        seen.add(ident);_text(item['name'],'策略名称',120);_text(item['description'],'策略说明',1000)
        reference=item['template']
        if not isinstance(reference,dict) or set(reference)!={'id','version'} or not isinstance(reference['id'],str) or type(reference['version']) is not int:
            raise ValueError('策略模板引用不完整')
        template=catalog.get(reference['id'],reference['version'])
        if 'agent' not in template['scopes']:raise ValueError('策略模板不适用于 Agent 范围')
        if item['event_model']!=_event_model(template):raise ValueError(item['name']+'的单事件/跨事件声明与模板不一致')
        if item['requested_status']!='draft':raise ValueError('导入包只能请求草案状态，不能携带批准、应用或生效状态')
        if item['effect'] not in ('block','notify','kill'):raise ValueError('策略处置动作不受支持')
        if not isinstance(item['operations'],list) or not item['operations'] or len(set(item['operations']))!=len(item['operations']) or any(op not in ('open','write','unlink','exec','connect') for op in item['operations']):
            raise ValueError('策略操作列表不合法')
        if not isinstance(item['parameters'],dict):raise ValueError('策略参数必须是结构化对象')
        if v3:
            if item['parameter_source'] not in ('fixed','server_resolved'):raise ValueError('固定策略参数来源不合法')
            if item['parameter_source']=='server_resolved' and (item['id']!='policy-store' or item['parameters']):raise ValueError('只有策略目录允许由服务端解析')
        if item['dsl']!={'mode':'template_rendered'}:raise ValueError('模板子配置只接受服务端渲染 DSL；自定义 DSL 请走高级 DSL 导入')

    assistants=value['assistant_fillable']
    if not isinstance(assistants,list) or len(assistants)>32:raise ValueError('待补参策略数量过多')
    for item in assistants:
        if not isinstance(item,dict) or set(item)!={'id','name','template','event_model','status','required_parameters'}:raise ValueError('待补参策略字段不完整')
        ident=_ident(item['id'],'待补参策略标识')
        if ident in seen:raise ValueError('策略包各分区的标识不能重复')
        seen.add(ident);_text(item['name'],'待补参策略名称',120)
        reference=item['template'];template=catalog.get(reference.get('id'),reference.get('version')) if isinstance(reference,dict) and set(reference)=={'id','version'} else None
        if not template or 'agent' not in template['scopes'] or item['event_model']!=_event_model(template) or item['status']!='requires_parameters':raise ValueError('待补参策略合同不一致')
        if not isinstance(item['required_parameters'],list) or not item['required_parameters'] or any(not isinstance(v,str) or not v.strip() or len(v)>120 for v in item['required_parameters']):raise ValueError('待补参字段说明不合法')
    if v3:
        if metadata['id']!='linux-task-coldstart':raise ValueError('场景化冷启动合同只用于 linux-task-coldstart 策略包')
        expected_slots={'read-boundary':'READ-BOUNDARY','write-boundary':'WRITE-BOUNDARY','exec-allowlist':'EXEC-ALLOWLIST',
                        'network-boundary':'NETWORK-BOUNDARY','secret-egress':'SECRET-EGRESS'}
        actual_slots={item['id']:item['template']['id'] for item in assistants}
        if actual_slots!=expected_slots:raise ValueError('场景化任务信封必须使用服务端发布的五个冷启动槽位')
        expected_fixed={'root-home','etc-sensitive','etc-write','kernel-control','boot-modules','device-memory','privileged-tools','policy-store'}
        if {item['id'] for item in policies}!=expected_fixed:raise ValueError('固定 Linux 基线必须完整且不能由上传包替换')
        fixed_templates={'root-home':'SYS-linux-root-home','etc-sensitive':'SYS-linux-etc-sensitive','etc-write':'SYS-linux-etc-write',
                         'kernel-control':'SYS-linux-kernel-control','boot-modules':'SYS-linux-boot-modules','device-memory':'SYS-linux-device-memory',
                         'privileged-tools':'SYS-linux-privileged-tools','policy-store':'SYS-policy-store'}
        if any(item['template']['id']!=fixed_templates[item['id']] for item in policies):
            raise ValueError('固定 Linux 基线模板不能由上传包替换')
        if next(item for item in policies if item['id']=='policy-store')['parameter_source']!='server_resolved':
            raise ValueError('策略目录只能由目标 DSH 的服务端运行上下文解析')

    controls=value['external_controls']
    if not isinstance(controls,list) or len(controls)>32:raise ValueError('外部控制数量过多')
    for item in controls:
        if not isinstance(item,dict) or set(item)!={'id','name','owner','status'} or item['owner']!='trusted_linux_launcher' or item['status']!='external_required':raise ValueError('Linux 启动器控制合同不合法')
        ident=_ident(item['id'],'外部控制标识')
        if ident in seen:raise ValueError('策略包各分区的标识不能重复')
        seen.add(ident);_text(item['name'],'外部控制名称',120)
    gaps=value['projection_gaps']
    if not isinstance(gaps,list) or len(gaps)>32:raise ValueError('能力缺口数量过多')
    for item in gaps:
        if not isinstance(item,dict) or set(item)!={'id','name','status','reason'}:raise ValueError('能力缺口字段不完整')
        ident=_ident(item['id'],'能力缺口标识')
        if ident in seen:raise ValueError('策略包各分区的标识不能重复')
        seen.add(ident);_text(item['name'],'能力缺口名称',120);_text(item['reason'],'能力缺口说明',500)
        if item['status'] not in ('requires_independent_task_domain','not_template_projectable','not_supported'):raise ValueError('能力缺口状态不受支持')
    if v3:
        parameterization=value['parameterization']
        expected_contract='coldstart-parameterization/v2' if metadata['version']>=4 else 'coldstart-parameterization/v1'
        if parameterization!={'contract':expected_contract,'skill':'server_pinned'}:
            raise ValueError('冷启动补参合同不受支持')
        profiles=value['profiles']
        if not isinstance(profiles,list) or not 1<=len(profiles)<=12:raise ValueError('场景 Profile 数量不合法')
        profile_ids=set()
        for profile in profiles:
            if not isinstance(profile,dict) or set(profile)!={'id','name','description','status','activation','policies'}:raise ValueError('场景 Profile 字段不完整')
            ident=_ident(profile['id'],'场景 Profile 标识')
            if ident in profile_ids:raise ValueError('场景 Profile 标识重复')
            profile_ids.add(ident);_text(profile['name'],'场景 Profile 名称',120);_text(profile['description'],'场景 Profile 说明',1000)
            if profile['status'] not in ('available','planned_unsupported') or profile['activation']!='user_confirmed':raise ValueError('场景 Profile 状态不受支持')
            if not isinstance(profile['policies'],list) or len(profile['policies'])>16:raise ValueError('场景 Profile 策略数量不合法')
            if profile['status']=='planned_unsupported' and profile['policies']:raise ValueError('未支持 Profile 不能携带可执行策略')
            policy_ids=set()
            for policy in profile['policies']:
                if not isinstance(policy,dict) or set(policy)!=V3_POLICY_KEYS:raise ValueError('场景 Profile 策略字段不完整')
                policy_id=_ident(policy['id'],'场景 Profile 策略标识')
                if policy_id in policy_ids:raise ValueError('同一场景 Profile 不能包含重复策略标识')
                policy_ids.add(policy_id);_text(policy['name'],'场景 Profile 策略名称',120);_text(policy['description'],'场景 Profile 策略说明',1000)
                reference=policy['template'];template=catalog.get(reference.get('id'),reference.get('version')) if isinstance(reference,dict) else None
                if not template or policy['event_model']!=_event_model(template) or policy['requested_status']!='draft' or policy['dsl']!={'mode':'template_rendered'}:raise ValueError('场景 Profile 策略合同不一致')
                if (policy['parameter_source']!='fixed' or not isinstance(policy['parameters'],dict) or
                    policy['effect'] not in ('block','notify','kill') or not isinstance(policy['operations'],list) or not policy['operations'] or
                    len(policy['operations'])!=len(set(policy['operations'])) or any(op not in ('open','write','unlink','exec','connect') for op in policy['operations'])):
                    raise ValueError('场景 Profile 只能携带合法的固定限制策略')
        expected_profiles={'dev-git':'available','dev-build':'available','dev-network':'available',
                           'database':'planned_unsupported','mail-cloud':'planned_unsupported','container-cluster':'planned_unsupported'}
        if {item['id']:item['status'] for item in profiles}!=expected_profiles:
            raise ValueError('场景 Profile 目录必须完整，未支持场景不能伪装为可用')
    return value


def _read(path):
    return validate(json.loads(path.read_text(encoding='utf-8')))


def _packs():
    return [_read(path) for path in sorted(PACK_ROOT.glob('*.json'))]


def get(ident,version=None):
    result=next((pack for pack in _packs() if pack['package']['id']==ident and (version is None or pack['package']['version']==version)),None)
    if not result:raise ValueError('策略包不存在或版本已经变化，请刷新')
    return result


def _package_hash(pack):
    return digest(pack)


def _installation_id(pack):
    meta=pack['package'];raw=f"{meta['id']}:{meta['version']}".encode()
    return 'ppi_'+hashlib.sha256(raw).hexdigest()[:32]


def assistant_parameter_fields(item):
    template=catalog.get(item['template']['id'],item['template']['version'])
    definition=catalog.public_definition(template)
    return [{key:value for key,value in field.items() if key in ('key','label','type','default','options','minimum','maximum')}
            for field in definition['parameters']]


def _assistant_public(item):
    template=catalog.get(item['template']['id'],item['template']['version'])
    return {'id':item['id'],'name':item['name'],'template_id':template['id'],'template_name':template['name'],
            'event_model':item['event_model'],'status':item['status'],'required':item['required_parameters'],
            'fields':assistant_parameter_fields(item)}


def public(pack,installation=None):
    meta=pack['package'];installed=installation is not None
    fixed=[{'id':item['id'],'name':item['name'],'description':item['description'],'template_id':item['template']['id'],
            'template_name':catalog.get(item['template']['id'],item['template']['version'])['name'],'event_model':item['event_model'],
            'status':'server_resolved' if item.get('parameter_source')=='server_resolved' else 'fixed','dsl':True} for item in pack['policies']]
    assistants=[_assistant_public(item) for item in pack['assistant_fillable']]
    entries=[*fixed,*assistants]
    profiles=[{'id':item['id'],'name':item['name'],'description':item['description'],'status':item['status'],
               'activation':item['activation'],'policy_count':len(item['policies'])} for item in pack.get('profiles',[])]
    return {'id':meta['id'],'version':meta['version'],'name':meta['name'],'summary':meta['description'],
            'target_os':pack['target']['os'],'scope':pack['target']['scope'],'source_package':meta['source'],
            'package_sha256':_package_hash(pack),'installation_id':installation['id'] if installation else None,
            'installation_state':'installed' if installed else 'available','installed':installed,
            'installed_at':installation['installed_at'] if installation else None,'entry_count':len(entries),
            'fixed_entries':fixed,'assistant_fillable':assistants,'entries':entries,'profiles':profiles,
            'parameterization_contract':pack.get('parameterization',{}).get('contract'),
            'external_controls':pack['external_controls'],'projection_gaps':pack['projection_gaps']}


def _unpack_installation(row):
    if not row:raise ValueError('策略包尚未安装，请先安装到模板库')
    value=dict(row);pack=validate(json.loads(value['package_json']))
    if value['package_hash']!=_package_hash(pack):raise ValueError('已安装策略包内容校验失败')
    value['package']=pack;value['source']=json.loads(value['source_json']);return value


def _installed(con=None):
    if con is None:
        with db.connect() as connection:return _installed(connection)
    return [_unpack_installation(row) for row in con.execute('SELECT * FROM policy_package_installations ORDER BY installed_at,id')]


def load_installation(ident,con=None):
    if con is None:
        with db.connect() as connection:return load_installation(ident,connection)
    return _unpack_installation(con.execute('SELECT * FROM policy_package_installations WHERE id=?',(ident,)).fetchone())


def directory():
    installed={(row['pack_id'],row['version']):row for row in _installed()};packs=[];seen=set()
    for pack in _packs():
        key=(pack['package']['id'],pack['package']['version']);row=installed.get(key)
        if row and row['package_hash']!=_package_hash(pack):raise ValueError('内置策略包与已安装同版本内容不一致')
        packs.append(public(pack,row));seen.add(key)
    for key,row in installed.items():
        if key not in seen:packs.append(public(row['package'],row))
    return {'schema':'agentscope.policy-package-directory/v2','packs':packs}


def schema():
    return json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))


def _source(body):
    allowed={'pack_id','version','filename','content'}
    if not isinstance(body,dict) or set(body)!=allowed:raise ValueError('策略包来源字段不完整')
    if body.get('pack_id'):
        if body.get('content') or body.get('filename'):raise ValueError('内置包与上传文件只能选择一种来源')
        if type(body.get('version')) is not int:raise ValueError('请选择内置策略包版本')
        return get(body['pack_id'],body['version']),{'kind':'builtin','id':body['pack_id'],'version':body['version']}
    content=body.get('content');filename=body.get('filename')
    if body.get('version') is not None or not isinstance(content,str) or not 1<=len(content.encode('utf-8'))<=200_000 or not isinstance(filename,str):
        raise ValueError('请提供不超过 200 KB 的 JSON 或 YAML 策略包')
    filename=_text(filename,'文件名',160).replace('\\','/')
    suffix=Path(filename).suffix.lower()
    if suffix not in ('.json','.yaml','.yml'):raise ValueError('策略包文件仅支持 .json、.yaml 或 .yml')
    try:value=json.loads(content) if suffix=='.json' else yaml.safe_load(content)
    except (ValueError,yaml.YAMLError) as error:raise ValueError('策略包文件无法解析') from error
    pack=validate(value)
    if pack['package']['version'] in (3,4) and _package_hash(pack)!=_package_hash(get('linux-task-coldstart',pack['package']['version'])):
        raise ValueError('场景化固定基线、任务信封和 Profile 由服务端发布，上传文件不能替换其内容或受控 Skill')
    return pack,{'kind':'file','filename':Path(filename).name}


def _installation_preview(source_body):
    pack,source=_source(source_body);package_hash=_package_hash(pack);meta=pack['package']
    with db.connect() as con:old=con.execute('SELECT * FROM policy_package_installations WHERE pack_id=? AND version=?',(meta['id'],meta['version'])).fetchone()
    installation=_unpack_installation(old) if old else None
    if installation and installation['package_hash']!=package_hash:raise ValueError('同一策略包版本已安装不同内容，请提升版本后再导入')
    preview_hash=digest({'package_hash':package_hash,'source':source})
    return pack,source,installation,preview_hash


def preview(body):
    pack,source,installation,preview_hash=_installation_preview(body)
    return {'schema':'agentscope.policy-package-install-preview/v1','preview_hash':preview_hash,'source':source,
            'package':public(pack,installation),'can_import':True,'runtime_policy_changed':False,
            'message':'结构校验通过；确认后只安装到模板库，不会选择 Agent 或改变运行策略。'}


@lifecycle
def import_package(body):
    source_body={key:body.get(key) for key in ('pack_id','version','filename','content')}
    pack,source,_,preview_hash=_installation_preview(source_body)
    if body.get('preview_hash')!=preview_hash:raise ValueError('导入预览已变化，请重新解析并核对')
    request_key=_text(body.get('request_key'),'幂等键',100);request_hash=digest({'preview_hash':preview_hash})
    key='install:'+request_key
    with db.connect() as con:prior=con.execute('SELECT * FROM policy_package_requests WHERE request_key=?',(key,)).fetchone()
    if prior:
        if prior['request_hash']!=request_hash:raise ValueError('幂等键已用于另一策略包或版本')
        saved=json.loads(prior['result_json']);installation=load_installation(saved['id'])
        return {'schema':'agentscope.policy-package-installation/v1',**public(installation['package'],installation),
                'created':saved['created'],'runtime_policy_changed':False,'message':'策略包已安装到模板库；尚未配置到任何 Agent。'}
    ident=_installation_id(pack);meta=pack['package']
    with db.connect() as con:
        old=con.execute('SELECT * FROM policy_package_installations WHERE pack_id=? AND version=?',(meta['id'],meta['version'])).fetchone()
        created=not bool(old)
        if old:
            row=_unpack_installation(old)
            if row['package_hash']!=_package_hash(pack):raise ValueError('同一策略包版本已安装不同内容，请提升版本后再导入')
            ident=row['id']
        else:
            con.execute('INSERT INTO policy_package_installations VALUES(?,?,?,?,?,?,?)',(ident,meta['id'],meta['version'],_package_hash(pack),json.dumps(pack,ensure_ascii=False,sort_keys=True),json.dumps(source,ensure_ascii=False,sort_keys=True),db.now()))
        result={'id':ident,'created':created}
        con.execute('INSERT INTO policy_package_requests VALUES(?,?,?,?)',(key,request_hash,json.dumps(result),'completed'))
        db.audit(con,None,'policy_package_installed','authenticated_operator',{'installation_id':ident,'pack_id':meta['id'],'version':meta['version'],'package_hash':_package_hash(pack),'created':created,'runtime_policy_changed':False})
    installation=load_installation(ident)
    return {'schema':'agentscope.policy-package-installation/v1',**public(pack,installation),'created':created,
            'runtime_policy_changed':False,'message':'策略包已安装到模板库；尚未配置到任何 Agent。'}


def _runtime_context(scope_id):
    row=configurations.target(scope_id,'agent')
    if row['environment']!='wsl' or row['agent_type']!='dsh':raise ValueError('当前策略包只能配置到受控 WSL DSH Agent')
    value=broker({'action':'agent-instance-package-context','instance_id':scope_id},timeout=8)
    if not row.get('generation') or value.get('generation')!=row['generation'] or value.get('domain_id')!=row.get('runtime',{}).get('domain_id'):
        raise ValueError('目标 DSH 运行身份已经变化，请刷新并重新获取参数建议')
    policy_store=value.get('policy_store');policy_store_match=value.get('policy_store_match');resources=value.get('resources');programs=value.get('programs',[])
    if not isinstance(policy_store,str) or not policy_store.endswith('/.actplane') or not policy_store.startswith('/') or re.search(r'[\x00-\x1f"\\]',policy_store):raise ValueError('未取得可信的策略与回执目录')
    if len(policy_store.encode())>62:raise ValueError('目标 DSH 的策略与回执目录超过 ActPlane 精确目录匹配上限')
    if policy_store_match!='**/.actplane':raise ValueError('策略与回执目录匹配合同不受支持')
    if not isinstance(resources,list) or not resources or any(not isinstance(item,dict) or not isinstance(item.get('execution'),str) for item in resources):raise ValueError('目标 DSH 尚无已核验资源映射')
    if not isinstance(programs,list) or any(not isinstance(item,str) or not item.startswith('/') for item in programs):raise ValueError('目标 DSH 的可信程序清单不合法')
    return row,{'generation':value['generation'],'domain_id':value['domain_id'],'policy_store':policy_store,
                'policy_hash':row.get('policy_hash'),'policy_store_match':policy_store_match,'resources':resources,'programs':programs,
                'binding_stage':'verified_runtime'}


def _plan_identity(row):
    from . import dsl_policy,system_policy
    return digest({'instance_id':row['id'],'agent_type':row['agent_type'],'environment':row['environment'],
                   'resources':row['resources'],'policy_hash':row['policy_hash'],
                   'launch_hash':(row.get('launch') or {}).get('hash'),
                   'system_policy_hash':system_policy.current()['policy_hash'],
                   'system_dsl_hash':dsl_policy.current('system')['document_hash'],
                   'agent_dsl_hash':dsl_policy.current(row['id'])['document_hash']})


def _pre_execution_context(scope_id):
    row=configurations.target(scope_id,'agent')
    if row['environment']!='wsl' or row['agent_type']!='dsh':raise ValueError('当前策略包只能配置到受控 WSL DSH Agent')
    if row.get('gate')!='closed':raise ValueError('冷启动 P0 必须在 DSH 执行任务前生成；请先停止此 DSH')
    value=broker({'action':'agent-instance-package-plan-context','instance_id':scope_id,'resources':row['resources'],
                  'policy':row['policy'],'policy_hash':row['policy_hash'],'agent_type':row['agent_type'],'launch':row.get('launch')},timeout=8)
    policy_store=value.get('policy_store');resources=value.get('resources');programs=value.get('programs',[])
    if value.get('binding_stage')!='pre_execution' or value.get('policy_store_match')!='instance-control-root':
        raise ValueError('未取得任务执行前的策略控制目录')
    if not isinstance(policy_store,str) or not policy_store.startswith('/') or policy_store.endswith('/.actplane') or re.search(r'[\x00-\x1f"\\]',policy_store):
        raise ValueError('任务执行前的策略控制目录不合法')
    if len(policy_store.encode())>62:raise ValueError('策略控制目录超过 ActPlane 精确目录匹配上限')
    if not isinstance(resources,list) or not resources or any(not isinstance(item,dict) or not isinstance(item.get('execution'),str) for item in resources):
        raise ValueError('目标 DSH 尚无已登记资源映射')
    if not isinstance(programs,list) or any(not isinstance(item,str) or not item.startswith('/') for item in programs):
        raise ValueError('可信程序清单不合法')
    return row,{'binding_stage':'pre_execution','instance_config_hash':_plan_identity(row),'generation':None,'domain_id':None,
                'policy_store':policy_store,'policy_store_match':'instance-control-root','policy_hash':row.get('policy_hash'),
                'resources':resources,'programs':programs}


def _parameterization_context(pack,scope_id):
    contract=pack.get('parameterization',{}).get('contract')
    return _pre_execution_context(scope_id) if contract=='coldstart-parameterization/v2' else _runtime_context(scope_id)


def suggestions(body):
    allowed={'installation_id','scope_id'}
    if not isinstance(body,dict) or set(body)!=allowed:raise ValueError('参数建议请求字段不完整')
    installation=load_installation(_text(body['installation_id'],'安装记录',80));pack=installation['package']
    if pack['package']['version']>=3:raise ValueError('V3 策略包请使用受控策略 Agent 补参链路')
    row,context=_runtime_context(_text(body['scope_id'],'目标 DSH',100))
    root=context['resources'][0]['execution'].rstrip('/')
    parameters={
        'policy-store':{'values':context['policy_store'],'operations':['write','unlink'],'effect':'block'},
        'secret-egress':{'target':root+'/secrets/seed.txt','endpoint':'127.0.0.1'},
        'write-boundary':{'target':root,'exception':root+'/output'},
    }
    required={item['id'] for item in pack['assistant_fillable']}
    if set(parameters)!=required:raise ValueError('此策略包没有受支持的完整参数建议合同')
    return {'schema':'agentscope.policy-package-parameter-suggestions/v1','installation_id':installation['id'],'scope_id':row['id'],
            'generation':context['generation'],'parameters':parameters,
            'resources':[{'execution':item['execution']} for item in context['resources']],
            'explanations':{'policy-store':'来自目标 DSH 当前受控执行域的策略与回执目录。','secret-egress':'敏感来源位于首个已登记资源；回环目标便于与默认离线策略区分验证。','write-boundary':'限制首个已登记资源，仅保留 output 子目录的既有写权限。'},
            'authority':'parameter_candidates_only','runtime_policy_changed':False}


def _configuration_id(pack,scope_id,policy_id):
    value=pack['package'];raw=f"{value['id']}:{value['version']}:{scope_id}:{policy_id}".encode()
    return 'tc_pkg_'+hashlib.sha256(raw).hexdigest()[:32]


def _materialize_entry(pack,installation,scope_id,item,parameters,assistant=False,context=None):
    if item.get('parameter_source')=='server_resolved':
        if item['id']!='policy-store' or not context:raise ValueError('服务端固定参数无法解析')
        parameters={'values':context['policy_store'],'operations':['write','unlink'],'effect':'block'}
    template=catalog.get(item['template']['id'],item['template']['version'])
    ident=_configuration_id(pack,scope_id,item['id'])
    body={'template_id':template['id'],'template_version':template['version'],'scope':'agent','workspace_id':None,
          'name':item['name'],'reason':template['reason'],'parameters':parameters,'base_revision':0,'request_key':'package-instantiation-preview','label_source_refs':[]}
    payload=configurations.materialize(ident,scope_id,body)
    if not assistant and (payload['effect']!=item['effect'] or set(payload['requested_operations'])!=set(item['operations'])):
        raise ValueError(item['name']+'的动作或操作与模板渲染结果不一致')
    from .candidate_admission import compile_execution
    payload['execution_facts']=compile_execution(payload.get('document'))
    payload.update(origin='package',package_ref={'id':pack['package']['id'],'version':pack['package']['version'],'entry_id':item['id'],'installation_id':installation['id']})
    dsl=payload['document']['original_dsl'];support=payload.get('execution_support') or {}
    projected={'id':item['id'],'configuration_id':ident,'name':item['name'],'description':item.get('description',template['summary']),
               'template':item['template'],'event_model':item['event_model'],'status':'draft','effect':payload['effect'],
               'operations':payload['requested_operations'],'parameters':payload['parameters'],'dsl':dsl,
               'dsl_sha256':hashlib.sha256(dsl.encode()).hexdigest(),'execution_support':support.get('status','limited')}
    return ident,body,payload,projected


def _inside_resources(value,context):
    if not isinstance(value,str):return None
    return next((root for root in (item['execution'].rstrip('/') for item in context['resources']) if value==root or value.startswith(root+'/')),None)


def _numeric_ipv4(value,full=False):
    if not isinstance(value,str) or not value:return False
    try:ipaddress.IPv4Address(value);return True
    except ipaddress.AddressValueError:pass
    if full or not value.endswith('.'):return False
    parts=value[:-1].split('.')
    return 1<=len(parts)<=3 and all(part.isascii() and part.isdigit() and 0<=int(part)<=255 for part in parts)


def _validate_parameter_candidate(item,parameters,context):
    ident=item['id']
    if ident in ('read-boundary','write-boundary'):
        target=parameters.get('target');exception=parameters.get('exception')
        root=_inside_resources(target,context) if isinstance(target,str) else None
        if not root or not isinstance(exception,str) or not _inside_resources(exception,context) or (exception!=target and not exception.startswith(target.rstrip('/')+'/')):
            raise ValueError('读取或写入边界必须位于同一已登记资源，例外只能是该范围自身或明确子路径')
    elif ident=='exec-allowlist':
        program=parameters.get('exception')
        if program not in context.get('programs',[]):raise ValueError('程序入口不在目标 DSH 的可信程序清单中')
    elif ident=='network-boundary':
        if not _numeric_ipv4(parameters.get('exception')):raise ValueError('网络边界只接受数字 IPv4 地址或前缀')
    elif ident=='secret-egress':
        if not _inside_resources(parameters.get('target'),context):raise ValueError('敏感来源必须属于目标 DSH 已登记资源')
        if not _numeric_ipv4(parameters.get('endpoint'),full=True):raise ValueError('敏感资料外发目标必须是完整 IPv4 地址')
    return parameters


def preview_parameter_candidate(pack,installation,scope_id,context,item,parameters):
    if item['id'] not in {entry['id'] for entry in pack['assistant_fillable']}:raise ValueError('补参槽位不属于当前策略包')
    _,_,_,projected=_materialize_entry(pack,installation,scope_id,item,parameters,True,context)
    _validate_parameter_candidate(item,projected['parameters'],context)
    return projected


def parameterization_provider():
    from .pi_provider import NativePiProvider
    return NativePiProvider()


def _parameterization_row(ident,con=None):
    if con is None:
        with db.connect() as connection:return _parameterization_row(ident,connection)
    row=con.execute('SELECT * FROM policy_package_parameterizations WHERE id=?',(ident,)).fetchone()
    if not row:raise ValueError('冷启动补参记录不存在或已经失效')
    return dict(row)


def _same_runtime(scope_id,context,broker_check=False):
    row=configurations.target(scope_id,'agent')
    same=(row.get('generation')==context.get('generation') and row.get('policy_hash')==context.get('policy_hash') and
          row.get('runtime',{}).get('domain_id')==context.get('domain_id'))
    if broker_check and same:
        _,current=_runtime_context(scope_id)
        same=all(current.get(key)==context.get(key) for key in ('generation','domain_id','policy_hash','policy_store'))
    return same


def _same_parameterization(scope_id,context,broker_check=False):
    if context.get('binding_stage')!='pre_execution':return _same_runtime(scope_id,context,broker_check)
    try:row=configurations.target(scope_id,'agent')
    except ValueError:return False
    same=row.get('gate')=='closed' and _plan_identity(row)==context.get('instance_config_hash') and row.get('policy_hash')==context.get('policy_hash')
    if broker_check and same:
        try:_,current=_pre_execution_context(scope_id)
        except (OSError,TimeoutError,ValueError,RuntimeError):return False
        same=all(current.get(key)==context.get(key) for key in ('binding_stage','instance_config_hash','policy_hash','policy_store','resources','programs'))
    return same


def _parameterization_public(row):
    proposal=json.loads(row['proposal_json']) if row.get('proposal_json') else None
    run=json.loads(row['run_json']) if row.get('run_json') else None
    context=json.loads(row['context_json'])
    task=json.loads(row['task_json'])
    state=row['state']
    if state in ('ready','needs_input') and not _same_parameterization(row['scope_id'],context):
        state='stale'
        with db.connect() as con:con.execute('UPDATE policy_package_parameterizations SET state=?,updated_at=? WHERE id=?',(state,db.now(),row['id']))
    return {'schema':'agentscope.policy-package-parameterization/v1','id':row['id'],'installation_id':row['installation_id'],
            'scope_id':row['scope_id'],'state':state,'binding_stage':context.get('binding_stage'),'task':task['task'],'proposal':proposal,'proposal_hash':row.get('proposal_hash'),
            'activity':(run or {}).get('activity',[]),'skill':(run or {}).get('skill'),
            'basis':(run or {}).get('basis'),
            'error':row.get('error'),'created_at':row['created_at'],'updated_at':row['updated_at'],
            'authority':'parameter_candidates_only','runtime_policy_changed':False}


def _run_parameterization(ident,provider=None):
    row=_parameterization_row(ident);context=json.loads(row['context_json']);task=json.loads(row['task_json'])
    with db.connect() as con:
        changed=con.execute("UPDATE policy_package_parameterizations SET state='running',updated_at=? WHERE id=? AND state='queued'",(db.now(),ident)).rowcount
    if not changed:return
    try:
        installation=load_installation(row['installation_id']);pack=installation['package']
        contract=pack.get('parameterization',{}).get('contract')
        if pack['package']['version']<3 or contract not in ('coldstart-parameterization/v1','coldstart-parameterization/v2') or pack['parameterization'].get('skill')!='server_pinned':
            raise ValueError('此策略包不支持策略 Agent 补参')
        def check_basis():
            current=_parameterization_row(ident)
            if current['state']=='cancelled':raise ValueError('冷启动补参已取消')
            if current['state']!='running' or not _same_parameterization(row['scope_id'],context):raise ValueError('目标任务资源或执行配置已经变化，请重新分析')
        from .policy_package_agent import ColdstartPolicyAgent
        runner=ColdstartPolicyAgent(row['scope_id'],provider or parameterization_provider(),check_basis,pack,installation,context,task.get('reference_workspace_id'))
        result,metadata=runner.run(
          '你是 Linux 冷启动策略补参 Agent。只分析当前策略包的任务信封并建议可用场景 Profile。'
          '固定 Linux 基线和策略控制目录由服务端负责。先读取槽位合同；需要项目事实时只调查已登记工作区。'
          '每个已配置槽位必须先通过参数预览工具，最终只提交候选编号。不能输出 DSL、批准、应用或扩大权限。',
          {'requirements':task['task'],'resources':[{'execution':item['execution']} for item in context['resources']],
           'trusted_programs':context.get('programs',[]),'profiles':[{'id':p['id'],'name':p['name'],'status':p['status']} for p in pack['profiles']]})
        check_basis()
        if not _same_parameterization(row['scope_id'],context,broker_check=True):raise ValueError('目标任务资源或执行配置已经变化，请重新分析')
        proposal_hash=digest({'installation_id':installation['id'],'package_hash':installation['package_hash'],'scope_id':row['scope_id'],
                              'context':context,'proposal':result})
        run={'skill':{k:runner.pinned_skill[k] for k in ('name','sha256','mount')},'activity':runner.usage()['activity'],
             'basis':{'installation_id':installation['id'],'package_sha256':installation['package_hash'],'instance_id':row['scope_id'],
                      'binding_stage':context.get('binding_stage'),'instance_config_sha256':context.get('instance_config_hash'),
                      'generation':context.get('generation'),'domain_id':context.get('domain_id'),'policy_sha256':context['policy_hash'],
                      'skill_sha256':runner.pinned_skill['sha256'],'system_prompt_sha256':metadata.get('system_prompt_hash'),
                      'tool_contract_sha256':metadata.get('tool_contract_hash')},
             'provider':{k:metadata[k] for k in ('provider','package','version','model','input_hash','system_prompt_hash','tool_contract_hash','duration_ms') if k in metadata}}
        with db.connect() as con:
            con.execute('UPDATE policy_package_parameterizations SET state=?,proposal_json=?,proposal_hash=?,run_json=?,error=NULL,updated_at=? WHERE id=? AND state=?',
                        (result['state'],json.dumps(result,ensure_ascii=False),proposal_hash,json.dumps(run,ensure_ascii=False),db.now(),ident,'running'))
            db.audit(con,None,'policy_package_parameterized','policy_agent',{'parameterization_id':ident,'installation_id':installation['id'],
                     'scope_id':row['scope_id'],'state':result['state'],'proposal_hash':proposal_hash,'runtime_policy_changed':False})
    except Exception as error:
        with db.connect() as con:
            current=con.execute('SELECT state FROM policy_package_parameterizations WHERE id=?',(ident,)).fetchone()
            if current and current['state']!='cancelled':
                con.execute('UPDATE policy_package_parameterizations SET state=?,error=?,updated_at=? WHERE id=?',('failed',str(error)[:1000],db.now(),ident))


def create_parameterization(body,provider=None):
    allowed={'installation_id','scope_id','task','reference_workspace_id','request_key'}
    if not isinstance(body,dict) or set(body)!=allowed:raise ValueError('冷启动补参请求字段不完整')
    installation=load_installation(_text(body['installation_id'],'安装记录',80));pack=installation['package']
    if pack['package']['version']<3:raise ValueError('此策略包使用旧版固定补参链路')
    scope_id=_text(body['scope_id'],'目标 DSH',100);task=_text(body['task'],'任务说明',2000)
    reference=body.get('reference_workspace_id')
    if reference is not None:reference=_text(reference,'参考工作区',64)
    _,context=_parameterization_context(pack,scope_id)
    key=_text(body['request_key'],'幂等键',100);request_hash=digest({'installation_id':installation['id'],'scope_id':scope_id,'task':task,'reference_workspace_id':reference,'context':context})
    with db.connect() as con:
        prior=con.execute('SELECT * FROM policy_package_parameterizations WHERE request_key=?',(key,)).fetchone()
        if prior:
            if prior['request_hash']!=request_hash:raise ValueError('幂等键已用于另一补参目标或任务')
            result=_parameterization_public(dict(prior));ident=prior['id']
        else:
            ident='ppz_'+uuid.uuid4().hex;now=db.now()
            con.execute('INSERT INTO policy_package_parameterizations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                        (ident,key,request_hash,installation['id'],scope_id,'queued',json.dumps(context,ensure_ascii=False),
                         json.dumps({'task':task,'reference_workspace_id':reference},ensure_ascii=False),None,None,None,None,now,now))
            result=_parameterization_public(_parameterization_row(ident,con))
    if result['state']=='queued':
        with PARAMETERIZATION_LOCK:
            if ident not in PARAMETERIZATION_FUTURES:
                future=PARAMETERIZATION_EXECUTOR.submit(_run_parameterization,ident,provider)
                PARAMETERIZATION_FUTURES[ident]=future
                def forget(done,run_id=ident):
                    with PARAMETERIZATION_LOCK:
                        if PARAMETERIZATION_FUTURES.get(run_id) is done:PARAMETERIZATION_FUTURES.pop(run_id,None)
                future.add_done_callback(forget)
    return result


def get_parameterization(ident):
    return _parameterization_public(_parameterization_row(_text(ident,'补参记录',80)))


def cancel_parameterization(ident):
    ident=_text(ident,'补参记录',80)
    with db.connect() as con:
        row=con.execute('SELECT state FROM policy_package_parameterizations WHERE id=?',(ident,)).fetchone()
        if not row:raise ValueError('冷启动补参记录不存在或已经失效')
        if row['state'] in ('queued','running'):con.execute('UPDATE policy_package_parameterizations SET state=?,updated_at=? WHERE id=?',('cancelled',db.now(),ident))
    return get_parameterization(ident)


def _bound_parameterization(body,installation,scope_id,context):
    ident=_text(body.get('parameterization_id'),'补参记录',80);row=_parameterization_row(ident)
    if row['installation_id']!=installation['id'] or row['scope_id']!=scope_id:raise ValueError('补参记录不属于当前策略包或目标 DSH')
    if row['state'] not in ('ready','needs_input'):raise ValueError('补参尚未就绪或已经失效')
    if body.get('proposal_hash')!=row.get('proposal_hash'):raise ValueError('补参候选已经变化，请重新核对')
    frozen=json.loads(row['context_json'])
    if digest(frozen)!=digest(context) or not _same_parameterization(scope_id,frozen,broker_check=True):
        raise ValueError('目标任务资源或执行配置已经变化，请重新分析')
    return json.loads(row['proposal_json'])


def _prepare_instantiation(body):
    installation=load_installation(_text(body['installation_id'],'安装记录',80));pack=installation['package']
    v3=pack['package']['version']>=3
    allowed={'installation_id','scope_id','parameters','parameterization_id','proposal_hash','selected_profile_ids'} if v3 else {'installation_id','scope_id','parameters'}
    if not isinstance(body,dict) or set(body)!=allowed:raise ValueError('策略包配置请求字段不完整')
    scope_id=_text(body['scope_id'],'目标 DSH',100);_,context=_parameterization_context(pack,scope_id)
    parameters=body['parameters'];all_slots={item['id'] for item in pack['assistant_fillable']}
    if not isinstance(parameters,dict) or set(parameters)-all_slots:raise ValueError('策略包参数包含未知槽位')
    selected_profiles=[];proposal=None
    if v3:
        proposal=_bound_parameterization(body,installation,scope_id,context)
        required={'read-boundary','write-boundary','exec-allowlist','network-boundary'}
        if not required<=set(parameters):raise ValueError('读取、写入、程序和网络边界必须全部补齐后才能生成草案')
        profile_ids=body['selected_profile_ids']
        if not isinstance(profile_ids,list) or len(profile_ids)!=len(set(profile_ids)):raise ValueError('场景 Profile 选择不合法')
        profiles={item['id']:item for item in pack['profiles']}
        if any(ident not in profiles or profiles[ident]['status']!='available' for ident in profile_ids):raise ValueError('只能选择当前策略包中可用的场景 Profile')
        selected_profiles=[profiles[ident] for ident in profile_ids]
    else:
        required=all_slots
        if set(parameters)!=required:raise ValueError('请完整填写策略包需要的参数，不能省略或添加其他项')
        if parameters.get('policy-store')!={'values':context['policy_store'],'operations':['write','unlink'],'effect':'block'}:
            raise ValueError('策略与回执目录必须使用目标 DSH 当前受控执行域的核验值')
    prepared=[];items=[]
    for item in pack['policies']:
        ident,values,payload,projected=_materialize_entry(pack,installation,scope_id,item,item['parameters'],context=context)
        prepared.append((ident,values,payload));items.append(projected)
    for item in pack['assistant_fillable']:
        if item['id'] not in parameters:continue
        ident,values,payload,projected=_materialize_entry(pack,installation,scope_id,item,parameters[item['id']],True,context)
        if v3:_validate_parameter_candidate(item,payload['parameters'],context)
        elif item['id']=='secret-egress':
            try:ipaddress.IPv4Address(payload['parameters']['endpoint'])
            except ipaddress.AddressValueError as error:raise ValueError('敏感资料外发目标必须是完整 IPv4 地址') from error
        elif item['id']=='write-boundary':
            target=payload['parameters']['target'];exception=payload['parameters']['exception']
            if exception==target or not exception.startswith(target.rstrip('/')+'/'):raise ValueError('任务允许写入目录必须是受约束资源范围内的明确子目录')
        prepared.append((ident,values,payload));items.append(projected)
    for profile in selected_profiles:
        for item in profile['policies']:
            profile_item={**item,'id':profile['id']+'-'+item['id'],'name':profile['name']+' · '+item['name']}
            ident,values,payload,projected=_materialize_entry(pack,installation,scope_id,profile_item,item['parameters'],context=context)
            projected['profile_id']=profile['id'];prepared.append((ident,values,payload));items.append(projected)
    if not v3 and len(items)!=len(pack['policies'])+len(pack['assistant_fillable']):raise ValueError('策略包没有完整生成全部子配置')
    preview_hash=digest({'installation_id':installation['id'],'package_hash':installation['package_hash'],'scope_id':scope_id,
                         'context_hash':digest(context),'proposal_hash':body.get('proposal_hash'),'items':items})
    return scope_id,installation,prepared,items,preview_hash,context


def preview_instantiation(body):
    scope_id,installation,_,items,preview_hash,context=_prepare_instantiation(body)
    return {'schema':'agentscope.policy-package-instantiation-preview/v1','preview_hash':preview_hash,'scope_id':scope_id,
            'installation_id':installation['id'],'package':public(installation['package'],installation),'policies':items,
            'binding_stage':context.get('binding_stage'),'target_generation':context.get('generation'),'can_create':True,'runtime_policy_changed':False,
            'message':str(len(items))+' 项服务端 DSL 已校验；确认后只会原子保存子配置草案。'}


def _project(installation,ids,created,preview_hash):
    items=[configurations.view(configurations.load(ident)) for ident in ids]
    return {'schema':'agentscope.policy-package-instantiation/v1','package':public(installation['package'],installation),
            'installation_id':installation['id'],'scope_id':items[0]['scope_id'] if items else None,'preview_hash':preview_hash,
            'state':'draft','created':created,'reused':len(items)-created,'items':items,
            'configuration_ids':[item['id'] for item in items],'template_ids':sorted({item['template_id'] for item in items}),
            'runtime_policy_changed':False,'message':str(len(items))+' 项子配置草案已保存；尚未提交审批或应用。'}


@lifecycle
def instantiate(body):
    installation=load_installation(_text(body.get('installation_id'),'安装记录',80))
    keys=('installation_id','scope_id','parameters','parameterization_id','proposal_hash','selected_profile_ids') if installation['version']>=3 else ('installation_id','scope_id','parameters')
    source={key:body.get(key) for key in keys}
    scope_id,installation,prepared,_,preview_hash,_=_prepare_instantiation(source)
    if body.get('preview_hash')!=preview_hash:raise ValueError('配置预览已变化，请重新核对服务端 DSL')
    request_key=_text(body.get('request_key'),'幂等键',100);request_hash=digest({'preview_hash':preview_hash,'scope_id':scope_id})
    key='instantiate:'+request_key
    with db.connect() as con:prior=con.execute('SELECT * FROM policy_package_requests WHERE request_key=?',(key,)).fetchone()
    if prior:
        if prior['request_hash']!=request_hash:raise ValueError('幂等键已用于另一策略包、版本或目标')
        saved=json.loads(prior['result_json']);return _project(installation,saved['ids'],saved['created'],preview_hash)
    ids=[];create=[]
    with db.connect() as con:
        for ident,values,payload in prepared:
            row=con.execute('SELECT archived FROM template_configurations WHERE id=?',(ident,)).fetchone()
            if row:
                current=configurations.load(ident,con=con)
                if row['archived'] or current.get('package_ref')!=payload['package_ref'] or digest(current['document'])!=digest(payload['document']):
                    raise ValueError('同一包策略在目标 DSH 下已有不同或已归档记录，请提升包版本后重新配置')
            else:create.append((ident,values,payload))
            ids.append(ident)
        if len(ids)!=len(prepared):raise ValueError('策略包子配置标识不完整')
        for ident,values,payload in create:configurations.insert(con,ident,scope_id,values,payload)
        result={'ids':ids,'created':len(create)}
        con.execute('INSERT INTO policy_package_requests VALUES(?,?,?,?)',(key,request_hash,json.dumps(result,ensure_ascii=False),'completed'))
        db.audit(con,None,'policy_package_instantiated','authenticated_operator',{'installation_id':installation['id'],'pack_id':installation['pack_id'],'version':installation['version'],'scope_id':scope_id,'preview_hash':preview_hash,'created':len(create),'entry_count':len(ids),'runtime_policy_changed':False})
    return _project(installation,ids,len(create),preview_hash)
