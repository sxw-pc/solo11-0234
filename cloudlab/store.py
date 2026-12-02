import json
import sqlite3
from contextlib import contextmanager

def connect(filename):
    db=sqlite3.connect(filename, isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA busy_timeout=3000')
    db.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, subsystem TEXT NOT NULL, object_id TEXT NOT NULL, event TEXT NOT NULL, version INTEGER NOT NULL, detail TEXT NOT NULL)')
    db.executescript("""
CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, architecture TEXT, features TEXT, generation INTEGER, observed_at INTEGER, version TEXT, verified_at INTEGER, zone TEXT);
CREATE TABLE IF NOT EXISTS api_usage(id TEXT PRIMARY KEY, workload TEXT, api TEXT, generation INTEGER, state TEXT, replica TEXT, node_id TEXT, observed_at INTEGER);
CREATE TABLE IF NOT EXISTS waves(id TEXT PRIMARY KEY, target TEXT, parent TEXT, max_unavailable INTEGER, zone_budgets TEXT, state TEXT);
    CREATE TABLE IF NOT EXISTS transitions(id TEXT PRIMARY KEY, wave_id TEXT, node_id TEXT, zone TEXT, node_generation INTEGER, released_at INTEGER, state TEXT);
    CREATE TABLE IF NOT EXISTS transition_probes(id TEXT PRIMARY KEY, transition_id TEXT, node_generation INTEGER, target TEXT, at INTEGER, healthy INTEGER);
CREATE TABLE IF NOT EXISTS migrations(id TEXT PRIMARY KEY, workload TEXT, old_api TEXT, new_api TEXT, expected TEXT, observed TEXT, baseline_config TEXT, state TEXT);
    CREATE TABLE IF NOT EXISTS rollbacks(id TEXT PRIMARY KEY, migration_id TEXT, node_id TEXT, node_version TEXT, config_version TEXT, state TEXT);
    CREATE TABLE IF NOT EXISTS workload_configs(workload TEXT PRIMARY KEY, version TEXT, state TEXT);

-- Real placement ledger for per-node upgrade qualification.
-- A binding receipt is the scheduler's acknowledged placement of one real
-- replica; a proof is the observed stop/recovery of that replica on a node;
-- a lease ties scheduler intent, destination admission and those proofs into
-- one revocable carrying relationship.  Debt is always keyed by replica,
-- never by workload name.
CREATE TABLE IF NOT EXISTS placement_bindings(
    id TEXT PRIMARY KEY,
    replica TEXT NOT NULL,
    workload TEXT NOT NULL,
    api TEXT NOT NULL,
    node_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    at INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'bind',
    lease_id TEXT,
    node_generation INTEGER,
    seq INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_placement_bindings_replica ON placement_bindings(replica);
CREATE TABLE IF NOT EXISTS placement_proofs(
    id TEXT PRIMARY KEY,
    lease_id TEXT,
    replica TEXT NOT NULL,
    workload TEXT,
    api TEXT,
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 0,
    node_generation INTEGER,
    seq INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_placement_proofs_replica ON placement_proofs(replica);
CREATE TABLE IF NOT EXISTS placement_leases(
    id TEXT PRIMARY KEY,
    workload TEXT NOT NULL,
    replica TEXT NOT NULL,
    api TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'move',
    from_node TEXT,
    to_node TEXT,
    state TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    intent_at INTEGER,
    admitted_at INTEGER,
    bound_at INTEGER,
    recovered_at INTEGER,
    stopped_at INTEGER,
    closed_at INTEGER,
    close_reason TEXT,
    migration_id TEXT,
    config_version TEXT,
    approver TEXT,
    approved_at INTEGER,
    detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_placement_leases_replica ON placement_leases(replica);
CREATE INDEX IF NOT EXISTS idx_placement_leases_target ON placement_leases(to_node, state);
""")
    # Upgrade databases created by older snapshots: add localization /
    # ordering columns that the new gate reads.  Fresh databases have them.
    migration_columns=(
        ('api_usage','replica','TEXT'),
        ('api_usage','node_id','TEXT'),
        ('api_usage','observed_at','INTEGER'),
        ('placement_bindings','seq','INTEGER'),
        ('placement_proofs','seq','INTEGER'),
    )
    for table,column,decl in migration_columns:
        existing={r['name'] for r in db.execute('PRAGMA table_info(%s)'%table)}
        if existing and column not in existing:
            db.execute('ALTER TABLE %s ADD COLUMN %s %s'%(table,column,decl))
    return db

@contextmanager
def transaction(db):
    nested=db.in_transaction
    db.execute('SAVEPOINT nested_action' if nested else 'BEGIN IMMEDIATE')
    try:
        yield
        db.execute('RELEASE SAVEPOINT nested_action' if nested else 'COMMIT')
    except:
        if nested:
            db.execute('ROLLBACK TO SAVEPOINT nested_action')
            db.execute('RELEASE SAVEPOINT nested_action')
        else: db.execute('ROLLBACK')
        raise

def record(db, subsystem, object_id, event, version, detail):
    db.execute('INSERT INTO evidence(subsystem,object_id,event,version,detail) VALUES(?,?,?,?,?)',
               (subsystem,object_id,event,version,json.dumps(detail,ensure_ascii=False,sort_keys=True)))

def report(db):
    return [dict(row) for row in db.execute('SELECT * FROM evidence ORDER BY id')]

def audit_run(subsystem):
    def decorate(fn):
        def wrapped(db, payload):
            with transaction(db):
                result=fn(db,payload)
                object_id=str(payload.get('id') or payload.get('pool') or payload.get('service') or 'unknown')
                record(db,subsystem,object_id,'decision',int(payload.get('generation',0) or 0),
                       {'input':payload,'result':result})
            return result
        return wrapped
    return decorate

def replay(filename, modules):
    source=connect(filename)
    decisions=[dict(row) for row in source.execute("SELECT subsystem,detail FROM evidence WHERE event='decision' ORDER BY id")]
    target=connect(':memory:')
    divergences=[]
    for index,entry in enumerate(decisions,1):
        fact=json.loads(entry['detail'])
        actual=modules[entry['subsystem']].run(target,fact['input'])
        if actual!=fact['result']:
            divergences.append({'step':index,'subsystem':entry['subsystem'],'expected':fact['result'],'actual':actual})
    tables=[r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('evidence','sqlite_sequence') ORDER BY name")]
    for table in tables:
        if not target.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            divergences.append({'table':table,'reason':'missing_in_replay'});continue
        before=[tuple(r) for r in source.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        after=[tuple(r) for r in target.execute('SELECT * FROM '+table+' ORDER BY rowid')]
        if before!=after:divergences.append({'table':table,'reason':'state_mismatch','before':before,'after':after})
    source.close();target.close()
    return {'decision_count':len(decisions),'verified':not divergences,'divergences':divergences}
