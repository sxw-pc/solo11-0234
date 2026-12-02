from .store import transaction,record,audit_run
from . import placement

@audit_run('inventory')
def run(db,x):
    with transaction(db):
        if x['op']=='node':
            old=db.execute('SELECT generation FROM nodes WHERE id=?',(x['id'],)).fetchone()
            if old and x['generation']<=old['generation']:return {'decision':'blocked','reason':'stale_generation'}
            db.execute('INSERT INTO nodes VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET architecture=excluded.architecture,features=excluded.features,generation=excluded.generation,observed_at=excluded.observed_at,version=excluded.version,verified_at=NULL,zone=excluded.zone',
                       (x['id'],x['architecture'],','.join(x['features']),x['generation'],x['observed_at'],x['version'],None,x.get('zone','z')))
            record(db,'inventory',x['id'],'node',x['generation'],x)
            return {'decision':'observed'}
        if x['op']=='usage':
            generation=int(x.get('generation') if x.get('generation') is not None else 1)
            old=db.execute('SELECT generation FROM api_usage WHERE id=?',(x['id'],)).fetchone()
            if old and generation<=old['generation']:
                return {'decision':'blocked','reason':'stale_usage_generation'}
            replica=placement.pick(x,'replica','replica_id','replica_uid','replica_name',
                                   'instance','instance_id','pod','pod_id','pod_name','uid')
            node_id=placement.pick(x,'node_id','node','node_name','observed_node','binding_node','target')
            observed_at=placement.at_of(x) or None
            db.execute('INSERT INTO api_usage(id,workload,api,generation,state,replica,node_id,observed_at) '
                       'VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET workload=excluded.workload,'
                       'api=excluded.api,generation=excluded.generation,state=excluded.state,'
                       'replica=excluded.replica,node_id=excluded.node_id,observed_at=excluded.observed_at',
                       (x['id'],x['workload'],x['api'],generation,'observed',replica,node_id,observed_at))
            record(db,'inventory',x['id'],'usage',generation,x)
            return {'decision':'observed'}
        if x['op']=='verify':
            node=db.execute('SELECT * FROM nodes WHERE id=?',(x['id'],)).fetchone()
            if not node or x['now']-node['observed_at']>x['max_age']:return {'decision':'blocked','reason':'stale_observation'}
            if x['architecture']!=node['architecture'] or not set(x['features']).issubset(set(node['features'].split(','))):return {'decision':'blocked','reason':'missing_capability'}
            deprecated_api=x.get('deprecated_api') or x.get('api')
            assessment=placement.evaluate_node(db,x['id'],now=x['now'],
                                               apis=[deprecated_api] if deprecated_api else None)
            if not assessment['allowed']:
                record(db,'inventory',x['id'],'verify_blocked',node['generation'],
                       {'at':x['now'],'deprecated_api':deprecated_api,'blockers':assessment['blockers']})
                return {'decision':'blocked','reason':'deprecated_api',
                        'usages':assessment['blocking_usage_ids'],
                        'blockers':assessment['blockers'],
                        'placement':placement._compact(assessment)}
            db.execute('UPDATE nodes SET verified_at=? WHERE id=?',(x['now'],x['id']))
            record(db,'inventory',x['id'],'verify',node['generation'],x)
            return {'decision':'verified','placement':placement._compact(assessment)}
        raise ValueError(x['op'])
