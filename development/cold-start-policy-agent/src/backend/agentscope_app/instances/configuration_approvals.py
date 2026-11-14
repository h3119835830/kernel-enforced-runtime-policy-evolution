"""Read-only links from an exact configuration binding to its approval record."""
from contextvars import ContextVar
from functools import wraps

_projection=ContextVar('configuration_approval_projection',default=None)
_metadata_checks=ContextVar('configuration_metadata_checks',default=None)

def metadata_checks():
    current=_metadata_checks.get()
    return current if current is not None else set()

def read_snapshot(function):
    """Share one approval observation within a response, never across reads."""
    @wraps(function)
    def wrapped(*args,**kwargs):
        if _projection.get() is not None:return function(*args,**kwargs)
        token=_projection.set({});metadata_token=_metadata_checks.set(set())
        try:return function(*args,**kwargs)
        finally:
            _metadata_checks.reset(metadata_token)
            _projection.reset(token)
    return wrapped

def link(con, ident, revision, scope, kind):
    table = {'template':'template_configuration_proposals', 'legacy':'system_policy_library_proposals'}[kind]
    rows = con.execute(f'''SELECT p.proposal_id, json_extract(s.value,'$.revision') AS revision
        FROM {table} p, json_each(p.selections_json) s
        JOIN instance_dsl_proposals d ON d.id=p.proposal_id
        WHERE json_extract(s.value,'$.id')=? AND d.scope_id=?
        ORDER BY p.rowid DESC''', (ident, scope)).fetchall()
    current = next((r for r in rows if r['revision'] == revision), None)
    chosen = current or (rows[0] if rows else None)
    stale=False
    if current is not None and kind=='template':
        latest=con.execute('SELECT revision FROM template_configurations WHERE id=?',(ident,)).fetchone()
        stale=bool(latest and latest['revision']!=revision)
    return {'approval_id':chosen['proposal_id'] if chosen else None,
            'approval_revision':chosen['revision'] if chosen else None,
            'approval_current':current is not None,'approval_stale':stale}


def state(linked, fallback):
    if not linked['approval_current']:
        return fallback
    if linked.get('approval_stale'):
        return 'stale'
    # Configuration directory reads only need the durable lifecycle projection.
    # Calling approval_views.detail() here revalidated the current Agent target,
    # which performs live controller observations. A package with 11 linked
    # configurations therefore turned one catalogue GET into repeated runtime
    # checks and exceeded the UI read deadline. Approval detail and apply still
    # perform full target, source and baseline revalidation before a decision.
    cache=_projection.get();ident=linked['approval_id']
    if cache is not None and ident in cache:return cache[ident]
    from .. import db
    with db.connect() as con:
        proposal=con.execute('SELECT state FROM instance_dsl_proposals WHERE id=?',(ident,)).fetchone()
        receipt=con.execute('SELECT state FROM policy_approval_decisions WHERE approval_id=? ORDER BY rowid DESC LIMIT 1',(ident,)).fetchone()
    value=fallback
    if proposal:
        terminal={
            'applied':'applied','rejected':'rejected','invalid':'invalid',
            'failed':'failed','superseded':'stale','splitting':'blocked',
        }.get(proposal['state'])
        value=terminal or 'pending'
        # A durable proposal terminal state must not regress to an older
        # approval receipt (for example applied -> approved).  Receipts refine
        # only a proposal that has not reached a terminal lifecycle state.
        if receipt and terminal is None:
            value={
                'approved':'approved','applying':'applying','applied':'applied',
                'failed':'failed','pause_unverified':'failed','stale':'stale',
                'withdrawn':'rejected',
            }.get(receipt['state'],value)
    if cache is not None:cache[ident]=value
    return value


def disabled(con, ident, scope, kind):
    """Only a successfully applied removal is a disabled lifecycle marker."""
    table = {'template':'template_configuration_proposals', 'legacy':'system_policy_library_proposals'}[kind]
    rows = con.execute(f"""SELECT p.*, d.documents_json FROM {table} p
        JOIN instance_dsl_proposals d ON d.id=p.proposal_id
        WHERE d.scope_id=? AND d.state='applied' ORDER BY d.rowid DESC""",(scope,)).fetchall()
    import json
    for row in rows:
        if any(s['id']==ident for s in json.loads(row['selections_json'])):
            return not any(d['id']==ident for d in json.loads(row['documents_json']))
    return False
