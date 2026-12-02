"""Real placement accounting for the cluster upgrade compatibility gate.

The legacy ``inventory.verify`` / ``wave.release`` gate treated every
``api_usage`` row whose state was ``observed`` as a global reason to block
*every* node.  That mis-blocked clean nodes: an old-interface workload
running on another node is not a reason to hold a node that never carries
that replica.

This module makes node qualification accountable to the real carrying
relationship.  Placement truth is assembled only from persisted facts:

* node generations / scan facts in ``nodes`` (the inventory generation lock
  and the wave transition generation fence),
* scheduler binding receipts in ``placement_bindings`` (the actual bind
  acknowledgements, with a per-replica scheduling generation lock),
* workload interface-usage observations in ``api_usage`` (optionally with a
  replica identity and observed node),
* migration configuration versions in ``workload_configs`` /
  ``migrations`` and the ``config_version`` linkage on leases.

Debt follows the **real replica** (pod/instance identity), never the
workload name: a restart, a drift or two coexisting replicas each produce
their own localization.

The adversarial gap this module closes is the window in which a scheduler
has issued a migration *intent* to move an old-API replica onto a verified
clean node, but the binding receipt (and even the physical recovery proof)
has not been persisted yet.  ``placement_leases`` ties the intent, the
destination node's admission right and the real stop/recovery proofs into
one revocable carrying lease.  :func:`evaluate_node` unions lease risk with
the receipt/proof fold, so neither a late receipt nor a missing receipt can
hide a node that actually carries (or is about to admit) old-interface
debt.

The module is deterministic for a given database and payload so evidence
replay reconstructs the same ledger.
"""

import json

from .store import transaction, record, audit_run


# Lease lifecycle states.
LEASE_INTENDED = 'intended'
LEASE_ADMITTED = 'admitted'
LEASE_BOUND = 'bound'
LEASE_CARRYING = 'carrying'
LEASE_DRAINING = 'draining'
LEASE_STOPPED = 'stopped'
LEASE_MIGRATED = 'migrated'
LEASE_CANCELLED = 'cancelled'
LEASE_REVOKED = 'revoked'
LEASE_ADMISSION_REJECTED = 'admission_rejected'

# States in which an open lease still represents unresolved placement risk.
OPEN_LEASE_STATES = (
    LEASE_INTENDED, LEASE_ADMITTED, LEASE_BOUND, LEASE_CARRYING,
    LEASE_DRAINING, 'active',
)
# Pure intent/admission phases: no physical receipt/proof yet, but the
# destination node has been named and may admit the replica at any moment.
PENDING_DEST_STATES = (LEASE_INTENDED, LEASE_ADMITTED)
TERMINAL_LEASE_STATES = (
    LEASE_STOPPED, LEASE_MIGRATED, LEASE_CANCELLED, LEASE_REVOKED,
    LEASE_ADMISSION_REJECTED,
)

CARRY_PROOF_KINDS = {
    'recovered', 'recovery', 'started', 'running', 'up', 'active',
    'restored', 'restore', 'recovered_replica',
}
STOP_PROOF_KINDS = {
    'stopped', 'stop', 'drained', 'drain', 'terminated', 'killed',
    'down', 'removed', 'evicted', 'stopped_replica',
}

OP_ALIASES = {
    'intent': 'intent',
    'place_intent': 'intent',
    'placement_intent': 'intent',
    'schedule_intent': 'intent',
    'migration_intent': 'intent',
    'scheduling_intent': 'intent',
    'create_intent': 'intent',
    'register_intent': 'intent',
    'new_intent': 'intent',
    'add_intent': 'intent',
    'open_intent': 'intent',
    'lease': 'intent',
    'create_lease': 'intent',
    'open_lease': 'intent',
    'register_lease': 'intent',
    'grant_lease': 'intent',
    'move': 'intent',
    'relocate': 'intent',
    'relocation': 'intent',
    'reschedule': 'intent',
    'schedule': 'intent',
    'schedule_move': 'intent',
    'move_replica': 'intent',
    'migrate': 'intent',
    'migrate_replica': 'intent',
    'migration': 'intent',
    'isolate': 'intent',
    'isolation': 'intent',
    'quarantine': 'intent',
    'evacuate': 'intent',
    'evacuation': 'intent',
    'admit': 'admit',
    'admission': 'admit',
    'node_admit': 'admit',
    'admit_node': 'admit',
    'accept': 'admit',
    'grant_admission': 'admit',
    'approve': 'approve',
    'approval': 'approve',
    'duty_approve': 'approve',
    'approve_lease': 'approve',
    'bind': 'bind',
    'binding': 'bind',
    'binding_receipt': 'bind',
    'bind_receipt': 'bind',
    'receipt': 'bind',
    'scheduler_receipt': 'bind',
    'scheduler_bind': 'bind',
    'bind_ack': 'bind',
    'ack': 'bind',
    'record_receipt': 'bind',
    'report_receipt': 'bind',
    'register_binding': 'bind',
    'unbind': 'unbind',
    'unbind_receipt': 'unbind',
    'binding_unbind': 'unbind',
    'proof': 'proof',
    'physical_proof': 'proof',
    'replica_proof': 'proof',
    'placement_proof': 'proof',
    'evidence': 'proof',
    'report_proof': 'proof',
    'record_proof': 'proof',
    'add_proof': 'proof',
    'observe_replica': 'proof',
    'recovery_proof': 'proof_recovered',
    'recover_replica': 'proof_recovered',
    'recover': 'proof_recovered',
    'recovered': 'proof_recovered',
    'start': 'proof_recovered',
    'started': 'proof_recovered',
    'stop_proof': 'proof_stopped',
    'drain_proof': 'proof_stopped',
    'stop_replica': 'proof_stopped',
    'stop': 'proof_stopped',
    'stopped': 'proof_stopped',
    'drain': 'proof_stopped',
    'drained': 'proof_stopped',
    'cancel': 'cancel',
    'cancel_lease': 'cancel',
    'delete_lease': 'cancel',
    'close_lease': 'cancel',
    'revoke': 'revoke',
    'revoke_lease': 'revoke',
    'abort_lease': 'cancel',
    'withdraw_intent': 'cancel',
    'evaluate': 'evaluate',
    'evaluation': 'evaluate',
    'status': 'evaluate',
    'node_status': 'evaluate',
    'placement_status': 'evaluate',
    'get_placement': 'evaluate',
    'check': 'evaluate',
    'qualify': 'evaluate',
    'qualification': 'evaluate',
    'verify_placement': 'evaluate',
    'placement_check': 'evaluate',
    'evaluate_placement': 'evaluate',
    'placement_evaluate': 'evaluate',
    'snapshot': 'snapshot',
    'ledger': 'snapshot',
    'placement_snapshot': 'snapshot',
    'get_snapshot': 'snapshot',
}


def pick(payload, *keys, default=None):
    """Return the first present, non-None field under any of ``keys``."""
    for key in keys:
        if key in payload and payload[key] is not None:
            return payload[key]
    return default


def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def at_of(payload):
    return as_int(pick(payload, 'at', 'now', 'time', 'minute', 'minutes',
                       'ts', 'timestamp', 'observed_at'), 0)


def pick_at(payload, *keys):
    value = pick(payload, *keys)
    return as_int(value) if value is not None else None


def approver_of(payload):
    value = pick(payload, 'approver', 'approved_by', 'duty_officer',
                 'officer', 'authorizer')
    if value is None or value is False:
        return None
    return str(value)


def gen_of(payload):
    value = pick(payload, 'generation', 'gen', 'epoch', 'scheduling_generation',
                 'placement_generation')
    return None if value is None else as_int(value, 0)


def _compact(assessment):
    """JSON-safe projection embedded in gate decisions/evidence."""
    return {
        'node': assessment.get('node'),
        'at': assessment.get('at'),
        'api_scope': assessment.get('api_scope'),
        'allowed': assessment.get('allowed'),
        'blocker_count': len(assessment.get('blockers', [])),
        'node_generation': assessment.get('node_generation'),
        'zone': assessment.get('zone'),
        'replicas': assessment.get('replicas', []),
        'config_versions': assessment.get('config_versions', {}),
    }


def known_deprecated_apis(db):
    """APIs declared deprecated by persisted inventory.verify decisions.

    The verify payload names the retired API; keeping that set in the audit
    ledger lets wave.release scope its placement check without trusting a
    release request to declare the workload universe.
    """
    apis = []
    rows = db.execute(
        "SELECT detail FROM evidence WHERE event='decision' AND subsystem='inventory' ORDER BY id"
    ).fetchall()
    for row in rows:
        try:
            detail = json.loads(row['detail'])
        except (ValueError, TypeError):
            continue
        api = (detail.get('input') or {}).get('deprecated_api')
        if api and api not in apis:
            apis.append(api)
    return apis


def _event_order(row):
    """Total fold ordering key for physical placement events.

    The append-only ledger sequence (``seq``, shared by receipts and
    proofs and allocated in persistence order) is the primary order: the
    gate reconciles the newest fact reported to it.  This stays safe when
    a late event carries a backdated minute and resolves same-minute
    opposing facts by real persistence order; per-table rowids are not
    comparable across the two tables.  Reported minute breaks ties for
    rows that predate the sequence column.
    """
    seq = as_int(row['seq']) if 'seq' in row.keys() else 0
    if seq:
        return (seq, as_int(row['at']), row['rid'])
    return (0, as_int(row['at']), row['rid'])


def replica_locations(db, replica):
    """Fold receipts and physical proofs for one real replica.

    Events are replayed in reported-time/global-sequence order; a carry
    event (bind receipt or recovery/start proof) marks the node carrying,
    a clear event (unbind receipt or stop/drain proof) clears it.  This is
    what makes debt follow the replica across restart, drift and dual-
    replica overlap instead of the workload name.
    """
    events = []
    for row in db.execute('SELECT rowid AS rid, * FROM placement_bindings WHERE replica=?',
                          (replica,)).fetchall():
        kind = (row['kind'] or 'bind').lower()
        carrying = kind != 'unbind'
        events.append({
            'order': _event_order(row),
            'node': row['node_id'],
            'carrying': carrying,
            'source': 'scheduler_receipt' if carrying else 'scheduler_unbind',
            'ref': row['id'],
            'at': as_int(row['at']),
            'generation': as_int(row['generation']),
            'lease_id': row['lease_id'],
        })
    for row in db.execute('SELECT rowid AS rid, * FROM placement_proofs WHERE replica=?',
                          (replica,)).fetchall():
        kind = (row['kind'] or '').lower()
        carrying = kind in CARRY_PROOF_KINDS
        events.append({
            'order': _event_order(row),
            'node': row['node_id'],
            'carrying': carrying,
            'source': 'physical_proof:' + kind,
            'ref': row['id'],
            'at': as_int(row['at']),
            'generation': as_int(row['generation']),
            'lease_id': row['lease_id'],
        })
    events.sort(key=lambda event: event['order'])
    carrying = {}
    for event in events:
        if event['carrying']:
            carrying[event['node']] = {
                'source': event['source'],
                'ref': event['ref'],
                'at': event['at'],
                'generation': event['generation'],
                'lease_id': event['lease_id'],
            }
        else:
            carrying.pop(event['node'], None)
    return {'carrying': carrying, 'history': events}


def _block(code, node, api, workload, **extra):
    block = {
        'code': code,
        'node': node,
        'api': api,
        'workload': workload,
    }
    for key, value in extra.items():
        if value is not None:
            block[key] = value
    return block


def evaluate_node(db, node_id, now=None, apis=None):
    """Decide whether ``node_id`` carries unresolved deprecated-API debt.

    Returns a JSON-safe assessment with ``allowed`` and granular
    ``blockers``.  Every blocker in the list pertains to ``node_id``; the
    gate callers translate ``allowed is False`` into their established
    reason codes (``deprecated_api`` / ``deprecated_api_pending``).
    """
    if apis is None:
        apis = known_deprecated_apis(db)
    elif isinstance(apis, str):
        apis = [apis]
    elif not isinstance(apis, (list, tuple, set)):
        apis = [apis]
    apis = [str(api) for api in apis if api]

    if apis:
        placeholders = ','.join('?' for _ in apis)
        usages = db.execute(
            "SELECT * FROM api_usage WHERE state='observed' AND api IN (%s) ORDER BY id"
            % placeholders, tuple(apis)
        ).fetchall()
        scope = list(apis)
    else:
        usages = db.execute(
            "SELECT * FROM api_usage WHERE state='observed' ORDER BY id"
        ).fetchall()
        scope = sorted({row['api'] for row in usages})

    blockers = []
    blocking_usage_ids = set()
    replicas = set()

    for usage in usages:
        usage_id = usage['id']
        api = usage['api']
        workload = usage['workload']
        replica = usage['replica']
        usage_node = usage['node_id']

        if not replica:
            # Legacy observation without a real-replica identity.  If it
            # carries an explicit observed node it is localized there;
            # otherwise the gate cannot prove any node clean and applies
            # the conservative global block (preserves the original
            # single-node workflow semantics).
            if usage_node:
                if usage_node == node_id:
                    blocking_usage_ids.add(usage_id)
                    blockers.append(_block(
                        'usage_location', node_id, api, workload,
                        usage_id=usage_id, source='api_usage.node_id',
                        ref=usage_id, at=usage['observed_at']))
            else:
                blocking_usage_ids.add(usage_id)
                blockers.append(_block(
                    'legacy_unlocalized_usage', node_id, api, workload,
                    usage_id=usage_id, source='api_usage', ref=usage_id))
            continue

        replicas.add(replica)
        locations = replica_locations(db, replica)
        here = locations['carrying'].get(node_id)
        # Lease safety follows the real replica (+workload), not the caller's
        # api tag spelling: a lease recorded under a default api name must
        # still coordinate the debt observed under the declared deprecated
        # api for the same replica.
        leases = db.execute(
            'SELECT * FROM placement_leases WHERE replica=? AND workload=? ORDER BY rowid',
            (replica, workload)).fetchall()
        open_leases = [lease for lease in leases
                       if lease['state'] in OPEN_LEASE_STATES]

        if here is not None:
            blocking_usage_ids.add(usage_id)
            blockers.append(_block(
                'replica_carrying', node_id, api, workload,
                replica=replica, usage_id=usage_id,
                source=here['source'], ref=here['ref'], at=here['at'],
                generation=here['generation'], lease_id=here.get('lease_id')))
        elif usage_node and usage_node == node_id and not locations['history']:
            # Usage observation localizes the replica, but no scheduler
            # receipt or physical proof has reconciled it yet.  Once the
            # placement ledger has events, its chronological fold wins and
            # a real stop proof clears the observed node.
            blocking_usage_ids.add(usage_id)
            blockers.append(_block(
                'usage_location', node_id, api, workload,
                replica=replica, usage_id=usage_id,
                source='api_usage.node_id', ref=usage_id,
                at=usage['observed_at']))
        for lease in leases:
            state = lease['state']
            if state in TERMINAL_LEASE_STATES:
                continue
            lid = lease['id']
            if lease['to_node'] == node_id:
                if state in PENDING_DEST_STATES:
                    blocking_usage_ids.add(usage_id)
                    blockers.append(_block(
                        'lease_intent', node_id, api, workload,
                        replica=replica, usage_id=usage_id,
                        source='placement_leases.to_node', ref=lid,
                        lease_id=lid, lease_state=state,
                        at=lease['updated_at'], generation=lease['generation'],
                        approver=lease['approver']))
                elif here is None and state in OPEN_LEASE_STATES:
                    blocking_usage_ids.add(usage_id)
                    blockers.append(_block(
                        'lease_placement', node_id, api, workload,
                        replica=replica, usage_id=usage_id,
                        source='placement_leases.to_node', ref=lid,
                        lease_id=lid, lease_state=state,
                        at=lease['updated_at'], generation=lease['generation']))
            if lease['from_node'] == node_id and state in OPEN_LEASE_STATES and here is None:
                # Origin node keeps carrying until a real stop/unbind proof
                # folds the replica away from it.
                blocking_usage_ids.add(usage_id)
                blockers.append(_block(
                    'lease_origin', node_id, api, workload,
                    replica=replica, usage_id=usage_id,
                    source='placement_leases.from_node', ref=lid,
                    lease_id=lid, lease_state=state,
                    at=lease['updated_at'], generation=lease['generation']))

        if not locations['history'] and not usage_node and not open_leases:
            # A replica-scoped old-API observation with no binding receipt,
            # physical proof, observed node or OPEN lease cannot be localized
            # to any node: fail closed for every candidate node rather than
            # guess.  Terminal (cancelled/rejected/closed) leases do not
            # localize current carry and must not suppress this net.
            blocking_usage_ids.add(usage_id)
            blockers.append(_block(
                'unlocalized_replica_usage', node_id, api, workload,
                replica=replica, usage_id=usage_id,
                source='api_usage', ref=usage_id))

    # Deduplicate granular blockers that share the same identity.
    seen = set()
    unique = []
    for block in blockers:
        key = (block['code'], block['node'], block.get('api'),
               block.get('replica'), block.get('lease_id'),
               block.get('ref'), block.get('usage_id'))
        if key in seen:
            continue
        seen.add(key)
        unique.append(block)
    unique.sort(key=lambda block: (block['code'], str(block.get('replica') or ''),
                                   str(block.get('ref') or '')))

    node_row = db.execute(
        'SELECT generation, zone, version, observed_at, verified_at FROM nodes WHERE id=?',
        (node_id,)).fetchone()
    config_rows = db.execute('SELECT workload, version, state FROM workload_configs').fetchall()
    config_versions = {row['workload']: {'version': row['version'], 'state': row['state']}
                       for row in config_rows}

    return {
        'node': node_id,
        'at': now,
        'api_scope': scope,
        'allowed': not unique,
        'blockers': unique,
        'blocking_usage_ids': sorted(blocking_usage_ids),
        'replicas': sorted(replicas),
        'node_generation': node_row['generation'] if node_row else None,
        'zone': node_row['zone'] if node_row else None,
        'node_verified_at': node_row['verified_at'] if node_row else None,
        'config_versions': config_versions,
    }


def qualifies(db, node_id, now=None, apis=None):
    return evaluate_node(db, node_id, now=now, apis=apis)['allowed']


def snapshot(db):
    return {
        'deprecated_apis': known_deprecated_apis(db),
        'nodes': [dict(row) for row in db.execute('SELECT * FROM nodes ORDER BY id')],
        'usage': [dict(row) for row in db.execute('SELECT * FROM api_usage ORDER BY id')],
        'leases': [dict(row) for row in db.execute('SELECT * FROM placement_leases ORDER BY rowid')],
        'bindings': [dict(row) for row in db.execute('SELECT * FROM placement_bindings ORDER BY rowid')],
        'proofs': [dict(row) for row in db.execute('SELECT * FROM placement_proofs ORDER BY rowid')],
        'configs': [dict(row) for row in db.execute('SELECT * FROM workload_configs ORDER BY workload')],
    }


def _replica_max_generation(db, replica):
    maximum = 0
    for table in ('placement_bindings', 'placement_proofs', 'placement_leases'):
        row = db.execute('SELECT MAX(generation) AS m FROM %s WHERE replica=?' % table,
                         (replica,)).fetchone()
        if row is not None and row['m'] is not None:
            maximum = max(maximum, as_int(row['m']))
    return maximum


def _next_event_seq(db):
    """Global monotonic sequence shared by receipt and proof events.

    Allocation happens inside the caller's write transaction (the gate
    runs under BEGIN IMMEDIATE), so same-minute opposing facts get a total
    persistence order that replay reproduces deterministically.
    """
    row = db.execute(
        'SELECT MAX(m) AS m FROM (SELECT MAX(seq) AS m FROM placement_bindings '
        'UNION ALL SELECT MAX(seq) AS m FROM placement_proofs)').fetchone()
    return as_int(row['m']) + 1 if row is not None and row['m'] is not None else 1


def _find_open_lease(db, lease_id, replica=None, node=None):
    if lease_id:
        row = db.execute('SELECT * FROM placement_leases WHERE id=?', (lease_id,)).fetchone()
        if row:
            return row
    if replica and node:
        return db.execute(
            "SELECT * FROM placement_leases WHERE replica=? AND (to_node=? OR from_node=?) "
            "AND state NOT IN (%s) ORDER BY rowid DESC LIMIT 1"
            % ','.join('?' for _ in TERMINAL_LEASE_STATES),
            (replica, node, node, *TERMINAL_LEASE_STATES)).fetchone()
    return None


def _refresh_lease(db, lease_id, event_at=None):
    """Advance a lease when physical proofs resolve both movement ends."""
    lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lease_id,)).fetchone()
    if lease is None or lease['state'] in TERMINAL_LEASE_STATES:
        return dict(lease) if lease else None
    event_at = at_of({'at': event_at}) if event_at is not None else None
    stop_src = db.execute(
        "SELECT 1 FROM placement_proofs WHERE replica=? AND node_id=? AND kind IN (%s) LIMIT 1"
        % ','.join('?' for _ in STOP_PROOF_KINDS),
        (lease['replica'], lease['from_node'], *sorted(STOP_PROOF_KINDS))
    ).fetchone() if lease['from_node'] else None
    stop_unbind = db.execute(
        "SELECT 1 FROM placement_bindings WHERE replica=? AND node_id=? AND kind='unbind' LIMIT 1",
        (lease['replica'], lease['from_node'])).fetchone() if lease['from_node'] else None
    recv_dst = db.execute(
        "SELECT 1 FROM placement_proofs WHERE replica=? AND node_id=? AND kind IN (%s) LIMIT 1"
        % ','.join('?' for _ in CARRY_PROOF_KINDS),
        (lease['replica'], lease['to_node'], *sorted(CARRY_PROOF_KINDS))
    ).fetchone() if lease['to_node'] else None
    bind_dst = db.execute(
        "SELECT 1 FROM placement_bindings WHERE replica=? AND node_id=? AND kind='bind' LIMIT 1",
        (lease['replica'], lease['to_node'])).fetchone() if lease['to_node'] else None

    if stop_src or stop_unbind:
        db.execute('UPDATE placement_leases SET stopped_at=COALESCE(stopped_at,?), updated_at=? WHERE id=?',
                   (event_at or lease['updated_at'], event_at or lease['updated_at'], lease_id))
    if recv_dst or bind_dst:
        db.execute('UPDATE placement_leases SET recovered_at=COALESCE(recovered_at,?), updated_at=? WHERE id=?',
                   (event_at or lease['updated_at'], event_at or lease['updated_at'], lease_id))

    fresh = db.execute('SELECT * FROM placement_leases WHERE id=?', (lease_id,)).fetchone()
    src_stopped = fresh['stopped_at'] is not None or stop_src is not None or stop_unbind is not None
    dst_carried = fresh['recovered_at'] is not None or recv_dst is not None or bind_dst is not None
    # Any lease that names both movement ends is a relocation coordination
    # and converges once the source stop and destination carry are evidenced;
    # the kind vocabulary (move/isolate/migrate/...) must not leave it open.
    if lease['from_node'] and lease['to_node']:
        if src_stopped and dst_carried:
            db.execute(
                "UPDATE placement_leases SET state='stopped', closed_at=?, close_reason='replica_relocated', updated_at=? WHERE id=?",
                (event_at or fresh['updated_at'], event_at or fresh['updated_at'], lease_id))
        elif src_stopped and fresh['state'] in (LEASE_CARRYING, LEASE_BOUND, LEASE_ADMITTED, LEASE_INTENDED):
            db.execute("UPDATE placement_leases SET state='draining', updated_at=? WHERE id=?",
                       (event_at or fresh['updated_at'], lease_id))
    return dict(db.execute('SELECT * FROM placement_leases WHERE id=?', (lease_id,)).fetchone())


def op_intent(db, x):
    lid = pick(x, 'id', 'lease_id', 'lease', 'lease_ref', 'intent_id')
    workload = pick(x, 'workload', 'workload_name', 'service')
    replica = pick(x, 'replica', 'replica_id', 'replica_uid', 'replica_name',
                   'instance', 'instance_id', 'pod', 'pod_id', 'pod_name', 'uid')
    api = pick(x, 'api', 'old_api', 'deprecated_api', 'interface', 'api_version', default='old/v1')
    from_node = pick(x, 'from_node', 'source_node', 'from', 'origin', 'source')
    to_node = pick(x, 'to_node', 'destination_node', 'destination', 'to',
                   'target_node', 'target', 'dest', 'dest_node', 'node', 'node_id')
    if not lid or not workload or not replica or not to_node:
        return {'decision': 'blocked', 'reason': 'missing_placement_identity',
                'missing': [k for k, v in (('id', lid), ('workload', workload),
                                           ('replica', replica), ('to_node', to_node)) if not v]}
    existing = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone()
    if existing is not None:
        same = (existing['replica'] == replica and existing['workload'] == workload
                and existing['api'] == api and existing['to_node'] == to_node
                and (existing['from_node'] == from_node or from_node is None))
        if same:
            return {'decision': 'reused', 'lease': lid, 'state': existing['state']}
        return {'decision': 'blocked', 'reason': 'lease_conflict', 'lease': lid}

    generation = gen_of(x)
    fence = _replica_max_generation(db, replica)
    if generation is not None and generation < fence:
        return {'decision': 'blocked', 'reason': 'stale_placement_generation',
                'lease': lid, 'generation': generation, 'observed_generation': fence}
    at = at_of(x)
    kind = (pick(x, 'kind', 'lease_kind', 'placement_kind', default='move') or 'move').lower()
    if kind in ('isolation', 'quarantine', 'evacuate'):
        kind = 'isolate'
    approver = approver_of(x)
    approved_at = pick_at(x, 'approved_at', 'approval_at', 'approved_minute')
    migration_id = pick(x, 'migration_id', 'migration')
    config_version = pick(x, 'config_version', 'config')
    detail = {k: x[k] for k in ('reason', 'note', 'source') if k in x}
    db.execute(
        'INSERT INTO placement_leases(id,workload,replica,api,kind,from_node,to_node,state,'
        'generation,created_at,updated_at,intent_at,approver,approved_at,migration_id,config_version,detail) '
        'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (lid, workload, replica, api, kind, from_node, to_node, LEASE_INTENDED,
         generation if generation is not None else fence, at, at, at,
         approver, approved_at, migration_id, config_version,
         json.dumps(detail, ensure_ascii=False, sort_keys=True)))
    record(db, 'placement', lid, 'intent', generation if generation is not None else fence,
           {'lease': lid, 'workload': workload, 'replica': replica, 'api': api,
            'from_node': from_node, 'to_node': to_node, 'kind': kind, 'at': at,
            'approver': approver})
    result = {'decision': 'intent_registered', 'lease': lid, 'state': LEASE_INTENDED,
              'replica': replica, 'to_node': to_node, 'from_node': from_node}
    if pick(x, 'admitted', 'accept', 'accepted', 'node_admitted', default=False):
        admitted = op_admit(db, {'op': 'admit', 'id': lid, 'lease_id': lid,
                                 'node': to_node, 'at': at, 'generation': generation,
                                 'approver': approver})
        result['admission'] = admitted
        result['state'] = admitted.get('state', LEASE_ADMITTED)
    return result


def op_admit(db, x):
    lid = pick(x, 'lease_id', 'lease', 'lease_ref', 'intent_id') or pick(x, 'id')
    lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone() if lid else None
    if lease is None:
        return {'decision': 'blocked', 'reason': 'unknown_lease', 'lease': lid}
    if lease['state'] in TERMINAL_LEASE_STATES:
        return {'decision': 'blocked', 'reason': 'lease_not_open', 'lease': lid, 'state': lease['state']}
    node = pick(x, 'node', 'node_id', 'admitting_node', 'admission_node', 'target')
    if node and lease['to_node'] and node != lease['to_node']:
        return {'decision': 'blocked', 'reason': 'admission_node_mismatch',
                'lease': lid, 'requested_node': node, 'destination': lease['to_node']}
    accepted = pick(x, 'accepted', 'accept', 'admit', 'granted', default=True)
    if accepted is False or str(accepted).lower() in ('false', '0', 'no'):
        at = at_of(x)
        db.execute("UPDATE placement_leases SET state=?, updated_at=? WHERE id=?",
                   (LEASE_ADMISSION_REJECTED, at or lease['updated_at'], lid))
        record(db, 'placement', lid, 'admission_rejected', as_int(lease['generation']),
               {'lease': lid, 'node': node or lease['to_node'], 'at': at})
        return {'decision': 'admission_rejected', 'lease': lid, 'state': LEASE_ADMISSION_REJECTED}
    at = at_of(x)
    approver = approver_of(x)
    if lease['state'] == LEASE_ADMITTED:
        return {'decision': 'reused', 'lease': lid, 'state': LEASE_ADMITTED}
    if lease['state'] in (LEASE_BOUND, LEASE_CARRYING, LEASE_DRAINING):
        # A late/duplicate admission must not regress a lease that already
        # has binding or physical-carry evidence.
        return {'decision': 'reused', 'lease': lid, 'state': lease['state']}
    db.execute("UPDATE placement_leases SET state=?, admitted_at=COALESCE(admitted_at,?), "
               "approver=COALESCE(?,approver), approved_at=COALESCE(approved_at,?), updated_at=? WHERE id=?",
               (LEASE_ADMITTED, at or None, approver,
                at or None, at or lease['updated_at'], lid))
    record(db, 'placement', lid, 'admitted', as_int(lease['generation']),
           {'lease': lid, 'node': node or lease['to_node'], 'at': at, 'approver': approver})
    return {'decision': 'admitted', 'lease': lid, 'state': LEASE_ADMITTED,
            'node': node or lease['to_node']}


def op_approve(db, x):
    lid = pick(x, 'lease_id', 'lease', 'lease_ref', 'intent_id') or pick(x, 'id')
    lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone() if lid else None
    if lease is None:
        return {'decision': 'blocked', 'reason': 'unknown_lease', 'lease': lid}
    approver = approver_of(x) or pick(x, 'approver', 'approved_by', 'duty_officer', 'officer', 'authorizer')
    if not approver:
        return {'decision': 'blocked', 'reason': 'missing_approver', 'lease': lid}
    at = at_of(x)
    # Duty-officer approval authorizes the treatment; an intent still in the
    # pure-intent phase becomes admitted to the destination.  Later phases
    # are preserved.
    if lease['state'] == LEASE_INTENDED:
        db.execute("UPDATE placement_leases SET approver=?, approved_at=COALESCE(approved_at,?), "
                   "state=?, admitted_at=COALESCE(admitted_at,?), updated_at=? WHERE id=?",
                   (str(approver), at or None, LEASE_ADMITTED, at or None,
                    at or lease['updated_at'], lid))
        new_state = LEASE_ADMITTED
    else:
        db.execute('UPDATE placement_leases SET approver=?, approved_at=COALESCE(approved_at,?), updated_at=? WHERE id=?',
                   (str(approver), at or None, at or lease['updated_at'], lid))
        new_state = lease['state']
    record(db, 'placement', lid, 'approved', as_int(lease['generation']),
           {'lease': lid, 'approver': str(approver), 'at': at, 'state': new_state})
    return {'decision': 'approved', 'lease': lid, 'approver': str(approver), 'state': new_state}


def _receipt_identity(x, fallback_lease=None):
    replica = pick(x, 'replica', 'replica_id', 'replica_uid', 'replica_name',
                  'instance', 'instance_id', 'pod', 'pod_id', 'pod_name', 'uid')
    node = pick(x, 'node', 'node_id', 'node_name', 'bind_node', 'target_node', 'target')
    workload = pick(x, 'workload', 'workload_name', 'service')
    api = pick(x, 'api', 'old_api', 'deprecated_api', 'interface', 'api_version', default='old/v1')
    lid = pick(x, 'lease_id', 'lease', 'lease_ref') or fallback_lease
    return replica, node, workload, api, lid


def op_bind(db, x, force_kind=None):
    rid = pick(x, 'id', 'receipt_id', 'binding_id', 'receipt', 'ack_id')
    replica, node, workload, api, lid = _receipt_identity(x)
    raw_kind = (pick(x, 'kind', 'event', 'type', 'receipt_kind', default='bind') or 'bind').lower()
    if force_kind:
        kind = force_kind
    elif raw_kind in ('unbind', 'unbound', 'removed', 'evicted', 'release'):
        kind = 'unbind'
    else:
        kind = 'bind'
    if not rid or not replica or not node:
        return {'decision': 'blocked', 'reason': 'missing_binding_identity',
                'missing': [k for k, v in (('id', rid), ('replica', replica), ('node', node)) if not v]}
    existing = db.execute('SELECT * FROM placement_bindings WHERE id=?', (rid,)).fetchone()
    if existing is not None:
        return {'decision': 'reused', 'receipt': rid, 'kind': existing['kind'],
                'replica': existing['replica'], 'node': existing['node_id'],
                'lease': existing['lease_id'], 'state': _lease_state(db, existing['lease_id'])}

    # Resolve workload/api/lease from the linked lease when the receipt omits them.
    lease = None
    if lid:
        lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone()
    if lease is None and replica and node:
        lease = _find_open_lease(db, None, replica, node)
    if lease is not None:
        lid = lease['id']
        workload = workload or lease['workload']
        api = api or lease['api']
    workload = workload or 'unknown-workload'
    api = api or 'old/v1'

    generation = gen_of(x)
    fence = _replica_max_generation(db, replica)
    if generation is not None and generation < fence:
        return {'decision': 'blocked', 'reason': 'stale_binding_generation',
                'receipt': rid, 'generation': generation, 'observed_generation': fence}
    generation_value = generation if generation is not None else fence
    at = at_of(x)
    node_generation = pick(x, 'node_generation', 'node_gen', 'generation_node')
    detail = json.dumps({k: x[k] for k in ('source', 'note') if k in x},
                        ensure_ascii=False, sort_keys=True)
    seq = _next_event_seq(db)
    db.execute(
        'INSERT INTO placement_bindings(id,replica,workload,api,node_id,generation,at,kind,lease_id,'
        'node_generation,seq,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
        (rid, replica, workload, api, node, generation_value, at, kind, lid,
         as_int(node_generation) if node_generation is not None else None, seq, detail))
    record(db, 'placement', rid, kind, generation_value,
           {'receipt': rid, 'replica': replica, 'node': node, 'kind': kind,
            'lease': lid, 'at': at, 'generation': generation_value})

    state = None
    if lease is not None and kind == 'bind' and node == lease['to_node']:
        if lease['state'] in (LEASE_INTENDED, LEASE_ADMITTED):
            db.execute("UPDATE placement_leases SET state=?, bound_at=COALESCE(bound_at,?), updated_at=? WHERE id=?",
                       (LEASE_BOUND, at or lease['intent_at'] or None, at or lease['updated_at'], lid))
        state = _refresh_lease(db, lid, at)
    elif lease is not None:
        state = _refresh_lease(db, lid, at)
    return {'decision': 'bound' if kind == 'bind' else 'unbound', 'receipt': rid,
            'kind': kind, 'replica': replica, 'node': node, 'lease': lid,
            'state': (state or {}).get('state') if isinstance(state, dict) else _lease_state(db, lid)}


def _lease_state(db, lid):
    if not lid:
        return None
    row = db.execute('SELECT state FROM placement_leases WHERE id=?', (lid,)).fetchone()
    return row['state'] if row else None


def op_proof(db, x, force_kind=None):
    pid = pick(x, 'id', 'proof_id', 'evidence_id', 'report_id')
    replica = pick(x, 'replica', 'replica_id', 'replica_uid', 'replica_name',
                   'instance', 'instance_id', 'pod', 'pod_id', 'pod_name', 'uid')
    node = pick(x, 'node', 'node_id', 'node_name', 'proof_node',
               'observed_node', 'target_node', 'target')
    raw_kind = (pick(x, 'kind', 'proof_kind', 'type', 'event') or '').lower()
    if force_kind == 'proof_recovered':
        kind = 'recovered'
    elif force_kind == 'proof_stopped':
        kind = 'stopped'
    elif raw_kind in CARRY_PROOF_KINDS:
        kind = 'recovered' if raw_kind != 'recovered' else 'recovered'
    elif raw_kind in STOP_PROOF_KINDS:
        kind = 'stopped'
    elif raw_kind in ('recovered', 'recovery', 'started', 'running'):
        kind = 'recovered'
    else:
        return {'decision': 'blocked', 'reason': 'missing_proof_kind', 'proof': pid,
                'supported': sorted(CARRY_PROOF_KINDS | STOP_PROOF_KINDS)}
    workload = pick(x, 'workload', 'service')
    api = pick(x, 'api', 'old_api', 'deprecated_api', 'interface', default='old/v1')
    lid = pick(x, 'lease_id', 'lease', 'lease_ref')
    if not pid or not replica or not node:
        return {'decision': 'blocked', 'reason': 'missing_proof_identity',
                'missing': [k for k, v in (('id', pid), ('replica', replica), ('node', node)) if not v]}
    existing = db.execute('SELECT * FROM placement_proofs WHERE id=?', (pid,)).fetchone()
    if existing is not None:
        return {'decision': 'reused', 'proof': pid, 'kind': existing['kind'],
                'replica': existing['replica'], 'node': existing['node_id'],
                'lease': existing['lease_id'], 'state': _lease_state(db, existing['lease_id'])}

    lease = None
    if lid:
        lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone()
    if lease is None:
        lease = _find_open_lease(db, None, replica, node)
    if lease is not None:
        lid = lease['id']
        workload = workload or lease['workload']
        api = api or lease['api']
    workload = workload or 'unknown-workload'
    generation = gen_of(x)
    fence = _replica_max_generation(db, replica)
    if generation is not None and generation < fence:
        return {'decision': 'blocked', 'reason': 'stale_placement_generation',
                'proof': pid, 'generation': generation, 'observed_generation': fence}
    generation_value = generation if generation is not None else fence
    at = at_of(x)
    node_generation = pick(x, 'node_generation', 'node_gen')
    detail = json.dumps({k: x[k] for k in ('source', 'note', 'healthy') if k in x},
                        ensure_ascii=False, sort_keys=True)
    seq = _next_event_seq(db)
    db.execute(
        'INSERT INTO placement_proofs(id,lease_id,replica,workload,api,node_id,kind,at,generation,'
        'node_generation,seq,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
        (pid, lid, replica, workload, api, node, kind, at, generation_value,
         as_int(node_generation) if node_generation is not None else None, seq, detail))
    record(db, 'placement', pid, 'proof_' + kind, generation_value,
           {'proof': pid, 'replica': replica, 'node': node, 'kind': kind,
            'lease': lid, 'at': at})

    state = None
    if lease is not None:
        if kind == 'recovered' and node == lease['to_node'] and lease['state'] in (
                LEASE_INTENDED, LEASE_ADMITTED, LEASE_BOUND):
            db.execute("UPDATE placement_leases SET state=?, recovered_at=COALESCE(recovered_at,?), updated_at=? WHERE id=?",
                       (LEASE_CARRYING, at or None, at or lease['updated_at'], lid))
        if kind == 'stopped' and node == lease['from_node'] and lease['state'] in (
                LEASE_CARRYING, LEASE_BOUND, LEASE_ADMITTED, LEASE_INTENDED):
            db.execute("UPDATE placement_leases SET stopped_at=COALESCE(stopped_at,?), updated_at=? WHERE id=?",
                       (at or None, at or lease['updated_at'], lid))
        state = _refresh_lease(db, lid, at)
    return {'decision': 'proof_recorded', 'proof': pid, 'kind': kind,
            'replica': replica, 'node': node, 'lease': lid,
            'state': (state or {}).get('state') if isinstance(state, dict) else _lease_state(db, lid)}


def op_cancel(db, x, target_state=LEASE_CANCELLED):
    lid = pick(x, 'lease_id', 'lease', 'lease_ref', 'intent_id') or pick(x, 'id')
    lease = db.execute('SELECT * FROM placement_leases WHERE id=?', (lid,)).fetchone() if lid else None
    if lease is None:
        return {'decision': 'blocked', 'reason': 'unknown_lease', 'lease': lid}
    if lease['state'] in TERMINAL_LEASE_STATES:
        # Never overwrite a settled lifecycle outcome (a completed
        # relocation, a rejection or an earlier cancellation/revocation).
        return {'decision': 'reused', 'lease': lid, 'state': lease['state']}
    at = at_of(x)
    reason = pick(x, 'reason', 'cancel_reason', default=target_state)
    event = 'revoked' if target_state == LEASE_REVOKED else 'cancelled'
    db.execute("UPDATE placement_leases SET state=?, closed_at=?, close_reason=?, updated_at=? WHERE id=?",
               (target_state, at or lease['updated_at'], str(reason), at or lease['updated_at'], lid))
    record(db, 'placement', lid, event, as_int(lease['generation']),
           {'lease': lid, 'reason': str(reason), 'at': at,
            'from_node': lease['from_node'], 'to_node': lease['to_node']})
    return {'decision': event, 'lease': lid, 'state': target_state, 'reason': str(reason)}


def op_evaluate(db, x):
    node = pick(x, 'node', 'node_id', 'node_name', 'id')
    if not node:
        return {'decision': 'blocked', 'reason': 'missing_node'}
    apis = pick(x, 'deprecated_api', 'api', 'apis', 'deprecated_apis')
    return evaluate_node(db, node, now=at_of(x) or None, apis=apis)


def op_snapshot(db, x):
    return snapshot(db)


HANDLERS = {
    'intent': op_intent,
    'admit': op_admit,
    'approve': op_approve,
    'bind': op_bind,
    'unbind': lambda db, x: op_bind(db, x, force_kind='unbind'),
    'proof': op_proof,
    'proof_recovered': lambda db, x: op_proof(db, x, force_kind='proof_recovered'),
    'proof_stopped': lambda db, x: op_proof(db, x, force_kind='proof_stopped'),
    'cancel': op_cancel,
    'revoke': lambda db, x: op_cancel(db, x, target_state=LEASE_REVOKED),
    'evaluate': op_evaluate,
    'snapshot': op_snapshot,
}

# Vocabulary ops that create an intent with an implied placement kind.
INTENT_KIND_HINTS = {
    'move': 'move', 'relocate': 'move', 'relocation': 'move',
    'reschedule': 'move', 'schedule': 'move', 'schedule_move': 'move',
    'move_replica': 'move', 'migrate': 'move', 'migrate_replica': 'move',
    'migration': 'move',
    'isolate': 'isolate', 'isolation': 'isolate', 'quarantine': 'isolate',
    'evacuate': 'isolate', 'evacuation': 'isolate',
}


@audit_run('placement')
def run(db, x):
    with transaction(db):
        raw_op = x.get('op') or x.get('action') or 'placement'
        raw_name = str(raw_op).lower()
        op = OP_ALIASES.get(raw_name, raw_name)
        handler = HANDLERS.get(op)
        if handler is op_intent and raw_name in INTENT_KIND_HINTS and not pick(
                x, 'kind', 'lease_kind', 'placement_kind'):
            # e.g. {"op":"evacuate", ...}: imply the isolate treatment kind.
            x = dict(x)
            x['kind'] = INTENT_KIND_HINTS[raw_name]
        if handler is None and raw_name in INTENT_KIND_HINTS:
            x = dict(x)
            x.setdefault('op', 'intent')
            x.setdefault('kind', INTENT_KIND_HINTS[raw_name])
            handler = op_intent
        if handler is None:
            raise ValueError(raw_op)
        return handler(db, x)


# ---------------------------------------------------------------------------
# Hooks invoked by migration settlement / rollback so the four source families
# stay joined in one ledger.  The gate itself derives current debt from
# api_usage.state plus the placement fold; these hooks record the config
# version linkage and the recovery/rollback evidence that auditors expect.
# ---------------------------------------------------------------------------

def link_migration(db, workload, old_api, migration_id, config_version=None, at=0):
    """Link open placement leases to a verified interface migration."""
    rows = db.execute(
        "SELECT id FROM placement_leases WHERE workload=? AND api=? "
        "AND (migration_id IS NULL OR migration_id='') ORDER BY rowid",
        (workload, old_api)).fetchall()
    ids = [row['id'] for row in rows]
    for lid in ids:
        db.execute(
            'UPDATE placement_leases SET migration_id=?, '
            'config_version=COALESCE(?, config_version), updated_at=? WHERE id=?',
            (migration_id, config_version, at, lid))
    record(db, 'placement', migration_id, 'migration_linked', 1,
           {'workload': workload, 'api': old_api,
            'migration_id': migration_id, 'config_version': config_version,
            'leases': ids, 'at': at})
    return ids


def note_rollback(db, migration_id, rollback_id, at=0):
    """Record that a rolled-back migration restores old-API debt visibility."""
    rows = db.execute(
        'SELECT id, state, replica, from_node, to_node FROM placement_leases '
        'WHERE migration_id=? ORDER BY rowid', (migration_id,)).fetchall()
    leases = [dict(row) for row in rows]
    record(db, 'placement', rollback_id, 'rollback_revived', 2,
           {'migration_id': migration_id, 'rollback': rollback_id,
            'leases': leases, 'at': at})
    return leases
