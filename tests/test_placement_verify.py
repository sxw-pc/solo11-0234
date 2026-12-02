"""Acceptance tests for placement-aware node upgrade qualification.

These tests encode the fixed canonical scenario from the gate redesign:

* 甲(jia) and 乙(yi) both scan generation 1 at minute 10 with amd64/cgroup2;
  甲 is verified at minute 12 while its observation is fresh.
* The old-interface workload W runs on 乙; inventory.usage records W using
  old/v1 with a real replica and a scheduler binding receipt localizing it
  to 乙.  甲 only runs new-interface workloads.
* The old global gate wrongly blocked 甲 with ``deprecated_api``; the
  placement ledger must instead clear 甲 and block only the nodes that
  really carry old-API replicas.

The adversarial timeline additionally drives the late-receipt gap
(intent at minute 12, 甲 released at 13, physical recovery at 14,
binding receipt at 15) and proves that the revocable carrying lease --
not the receipt order -- is what keeps the destination blocked.

Covered acceptance dimensions:
  global false-blocking, cross-node dual replicas, late receipts,
  migration rejection, old-interface reappearance after rollback,
  scheduling between verify and release, both approved treatment paths,
  generation locks, evidence replay and the original workflow contract.
"""
import json
import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect, replay
from cloudlab import inventory, wave, migration, placement

OLD = {'replicas': 3, 'minAvailable': 2, 'selector': {'app': 'web'}}
GOOD = {'desiredReplicas': 3, 'availability': {'minimumReady': 2},
        'selector': {'app': 'web'}}
BAD = {'desiredReplicas': 2, 'availability': {'minimumReady': 2},
       'selector': {'app': 'web'}}

DEPRECATED = 'old/v1'
NEW_API = 'new/v2'


class PlacementVerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / 'placement.sqlite')
        self.db = connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # Small drivers over the four entry points.
    # ------------------------------------------------------------------
    def node(self, node_id, zone='z', generation=1, observed_at=10,
             version='1.29', architecture='amd64', features=('cgroup2',)):
        return inventory.run(self.db, dict(
            op='node', id=node_id, architecture=architecture,
            features=list(features), generation=generation,
            observed_at=observed_at, version=version, zone=zone))

    def verify(self, node_id, now=12, max_age=10, architecture='amd64',
               features=('cgroup2',), deprecated_api=DEPRECATED):
        return inventory.run(self.db, dict(
            op='verify', id=node_id, now=now, max_age=max_age,
            architecture=architecture, features=list(features),
            deprecated_api=deprecated_api))

    def usage(self, usage_id, workload, api, replica=None, node_id=None,
              generation=1, at=None):
        payload = dict(op='usage', id=usage_id, workload=workload, api=api,
                       generation=generation)
        if replica is not None:
            payload['replica'] = replica
        if node_id is not None:
            payload['node_id'] = node_id
        if at is not None:
            payload['at'] = at
        return inventory.run(self.db, payload)

    def put(self, payload):
        return placement.run(self.db, payload)

    def release(self, wave_id, transition, node_id, now=13, **extra):
        payload = dict(op='release', id=wave_id, transition=transition,
                       node=node_id, now=now)
        payload.update(extra)
        return wave.run(self.db, payload)

    def plan(self, wave_id='wave', target='1.30', max_unavailable=2,
             zone_budgets=None, parent=None):
        payload = dict(op='plan', id=wave_id, target=target,
                       max_unavailable=max_unavailable)
        if zone_budgets is not None:
            payload['zone_budgets'] = zone_budgets
        if parent is not None:
            payload['parent'] = parent
        return wave.run(self.db, payload)

    def migration_config(self, workload='W', version='cfg1'):
        return migration.run(self.db, dict(
            op='config', workload=workload, version=version))

    def migration_verify(self, migration_id='m1', workload='W',
                         old_manifest=OLD, new_manifest=GOOD,
                         new_config_version=None):
        payload = dict(op='verify', id=migration_id, workload=workload,
                       old_api=DEPRECATED, new_api=NEW_API,
                       old_manifest=old_manifest, new_manifest=new_manifest)
        if new_config_version is not None:
            payload['new_config_version'] = new_config_version
        return migration.run(self.db, payload)

    def inventory_decisions(self):
        rows = self.db.execute(
            "SELECT detail FROM evidence WHERE event='decision' "
            "AND subsystem='inventory' ORDER BY id").fetchall()
        return [json.loads(row['detail']) for row in rows]

    def wave_decisions(self):
        rows = self.db.execute(
            "SELECT detail FROM evidence WHERE event='decision' "
            "AND subsystem='wave' ORDER BY id").fetchall()
        return [json.loads(row['detail']) for row in rows]

    def blocker_codes(self, node_id, api=DEPRECATED):
        assessment = placement.evaluate_node(self.db, node_id, None, [api])
        return assessment['allowed'], assessment['blockers']

    def seed_canonical(self):
        """The fixed 原件 topology: 甲 clean at 12, W old replica on 乙."""
        self.node('jia')
        self.node('yi')
        # 甲 runs only the new-interface workload.
        self.usage('u-new-jia', 'Wnew', NEW_API, replica='rn-jia',
                   node_id='jia', generation=1, at=10)
        # W uses old/v1; its real replica r-w is bound to 乙 by the
        # scheduler's actual receipt.
        self.usage('u-w', 'W', DEPRECATED, replica='r-w',
                   node_id='yi', generation=1, at=10)
        self.put(dict(op='bind', id='receipt-w-yi', replica='r-w',
                      workload='W', api=DEPRECATED, node='yi',
                      generation=1, at=10))

    # ------------------------------------------------------------------
    # 1. The fixed canonical scenario: global false blocking is gone.
    # ------------------------------------------------------------------
    def test_canonical_jia_verified_while_yi_blocked_by_real_placement(self):
        self.seed_canonical()

        jia = self.verify('jia', now=12, max_age=10)
        self.assertEqual(jia['decision'], 'verified', jia)
        self.assertEqual(jia['placement']['blocker_count'], 0)
        self.assertIsNone(jia.get('reason'))

        yi = self.verify('yi', now=12, max_age=10)
        self.assertEqual(yi['decision'], 'blocked')
        self.assertEqual(yi['reason'], 'deprecated_api')
        self.assertEqual(yi['usages'], ['u-w'])
        jia_blocks = [b for b in yi['blockers']
                      if b.get('replica') == 'r-w' and b['node'] == 'yi']
        self.assertTrue(jia_blocks, yi['blockers'])
        self.assertEqual(jia_blocks[0]['code'], 'replica_carrying')
        self.assertEqual(jia_blocks[0]['ref'], 'receipt-w-yi')

        # Direct assessment agrees: 甲 is clean, 乙 carries the old replica.
        self.assertTrue(placement.qualifies(self.db, 'jia', 12, [DEPRECATED]))
        self.assertFalse(placement.qualifies(self.db, 'yi', 12, [DEPRECATED]))

    def test_clean_node_release_succeeds_at_release_point(self):
        self.seed_canonical()
        self.assertEqual(self.verify('jia', now=12, max_age=10)['decision'],
                         'verified')
        self.plan('wave-clean', max_unavailable=1)
        result = self.release('wave-clean', 't-jia', 'jia', now=12)
        self.assertEqual(result['decision'], 'released', result)
        self.assertEqual(result['placement']['blocker_count'], 0)
        row = self.db.execute(
            "SELECT node_id,state,node_generation,released_at FROM transitions "
            "WHERE id='t-jia'").fetchone()
        self.assertEqual(tuple(row), ('jia', 'applying', 1, 12))

    # ------------------------------------------------------------------
    # 2. The late-receipt adversarial timeline from the spec.
    # ------------------------------------------------------------------
    def test_intent_lease_closes_late_receipt_and_physical_recovery_gap(self):
        self.seed_canonical()

        # Minute 12: 甲's verification snapshot is clean (the move intent
        # has not landed in the gate yet in this ordering).
        snapshot = self.verify('jia', now=12, max_age=10)
        self.assertEqual(snapshot['decision'], 'verified', snapshot)
        self.assertEqual(
            self.db.execute("SELECT verified_at FROM nodes WHERE id='jia'")
            .fetchone()[0], 12)

        # Minute 12: scheduler issues the W move intent 乙 -> 甲; the duty
        # officer approved the treatment and 甲 grants admission.
        intent = self.put(dict(
            op='intent', id='lease-move-w', workload='W', replica='r-w',
            api=DEPRECATED, kind='move', from_node='yi', to_node='jia',
            generation=2, at=12, approver='duty-lead', approved_at=12,
            migration_id=None))
        self.assertEqual(intent['decision'], 'intent_registered')
        self.assertEqual(intent['state'], 'intended')
        admitted = self.put(dict(op='admit', id='lease-move-w', node='jia',
                                 at=12, generation=2))
        self.assertEqual(admitted['decision'], 'admitted')

        # The open lease alone is enough to block 甲 at the minute-13
        # release start point -- the old minute-12 verification must not
        # serve as the release credential.
        allowed, blockers = self.blocker_codes('jia')
        self.assertFalse(allowed)
        self.assertIn('lease_intent', {b['code'] for b in blockers})
        self.assertTrue(any(b.get('lease_id') == 'lease-move-w'
                            and b['node'] == 'jia' for b in blockers))

        self.plan('wave-late', target='1.30', max_unavailable=1)
        release = self.release('wave-late', 't-jia', 'jia', now=13)
        self.assertEqual(release['decision'], 'blocked')
        self.assertEqual(release['reason'], 'deprecated_api_pending')
        self.assertIn('lease_intent',
                      {b['code'] for b in release['blockers']})
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM transitions WHERE id='t-jia'")
            .fetchone()[0], 0)

        # A fresh verify at minute 13 is blocked; the historical
        # verified_at=12 receipt is retained, never rewritten.
        recheck = self.verify('jia', now=13, max_age=100)
        self.assertEqual(recheck['decision'], 'blocked')
        self.assertEqual(recheck['reason'], 'deprecated_api')
        self.assertEqual(
            self.db.execute("SELECT verified_at FROM nodes WHERE id='jia'")
            .fetchone()[0], 12)

        # Minute 14: the old replica physically recovers on 甲.  This proof
        # is independent of any scheduler receipt.
        recovery = self.put(dict(
            op='proof', id='proof-recover-jia', lease='lease-move-w',
            kind='recovered', replica='r-w', node='jia', at=14,
            generation=2))
        self.assertEqual(recovery['decision'], 'proof_recorded')
        self.assertEqual(recovery['state'], 'carrying')
        allowed14, blocks14 = self.blocker_codes('jia')
        self.assertFalse(allowed14)
        phys = [b for b in blocks14 if b['code'] == 'replica_carrying']
        self.assertTrue(phys and phys[0]['source'] == 'physical_proof:recovered',
                        blocks14)

        # Minute 15: the binding receipt arrives late.  The gate was
        # already safe; the receipt now corroborates the real placement.
        late = self.put(dict(
            op='bind', id='receipt-late-jia', lease='lease-move-w',
            replica='r-w', workload='W', api=DEPRECATED, node='jia',
            generation=2, at=15))
        self.assertEqual(late['decision'], 'bound')
        self.assertEqual(late['state'], 'carrying')
        allowed15, blocks15 = self.blocker_codes('jia')
        self.assertFalse(allowed15)
        self.assertTrue(any(b['replica'] == 'r-w' and b['node'] == 'jia'
                             and b['ref'] == 'receipt-late-jia'
                             for b in blocks15))

        # 乙 still serves the original old replica: no stop proof exists,
        # so it remains blocked as the origin of the move.
        yi_allowed, yi_blocks = self.blocker_codes('yi')
        self.assertFalse(yi_allowed)
        self.assertTrue(any(b['replica'] == 'r-w' and b['node'] == 'yi'
                           for b in yi_blocks))

        # Past decisions are preserved verbatim in the evidence ledger.
        inv_decisions = self.inventory_decisions()
        v12 = [d for d in inv_decisions
               if d['input'].get('id') == 'jia' and d['input'].get('now') == 12]
        self.assertEqual(len(v12), 1)
        self.assertEqual(v12[0]['result']['decision'], 'verified')
        wave_decisions = self.wave_decisions()
        blocked_release = [d for d in wave_decisions
                           if d['input'].get('transition') == 't-jia']
        self.assertEqual(len(blocked_release), 1)
        self.assertEqual(blocked_release[0]['result']['reason'],
                         'deprecated_api_pending')

    def test_intent_blocks_and_revoked_lease_restores_release(self):
        self.seed_canonical()
        self.assertEqual(self.verify('jia', now=12, max_age=10)['decision'],
                         'verified')
        self.put(dict(op='intent', id='lease-cancel', workload='W',
                      replica='r-w', api=DEPRECATED, from_node='yi',
                      to_node='jia', generation=2, at=12))
        self.assertFalse(placement.qualifies(self.db, 'jia', 13, [DEPRECATED]))
        self.plan('wave-cancel', max_unavailable=1)
        self.assertEqual(self.release('wave-cancel', 't1', 'jia', now=13)
                         ['reason'], 'deprecated_api_pending')

        revoked = self.put(dict(op='cancel', id='lease-cancel',
                                 reason='scheduler_cancelled', at=13))
        self.assertEqual(revoked['decision'], 'cancelled')
        self.assertTrue(placement.qualifies(self.db, 'jia', 14, [DEPRECATED]))
        released = self.release('wave-cancel', 't1', 'jia', now=14)
        self.assertEqual(released['decision'], 'released', released)

    # ------------------------------------------------------------------
    # 3. Cross-node dual replicas and restart/drift follow the replica.
    # ------------------------------------------------------------------
    def test_dual_replicas_and_restart_debt_follows_real_replicas(self):
        self.node('jia')
        self.node('yi')
        # Two coexisting old-API replicas of the same workload W on
        # different nodes (rollout overlap / drift).
        self.usage('u-r1', 'W', DEPRECATED, replica='r1', node_id='yi', at=10)
        self.usage('u-r2', 'W', DEPRECATED, replica='r2', node_id='jia', at=10)
        self.put(dict(op='bind', id='rcpt-r1', replica='r1', workload='W',
                      api=DEPRECATED, node='yi', generation=1, at=10))
        self.put(dict(op='bind', id='rcpt-r2', replica='r2', workload='W',
                      api=DEPRECATED, node='jia', generation=1, at=10))

        jia = self.verify('jia', now=12, max_age=100)
        yi = self.verify('yi', now=12, max_age=100)
        self.assertEqual(jia['reason'], 'deprecated_api')
        self.assertEqual(yi['reason'], 'deprecated_api')
        self.assertEqual({b['replica'] for b in jia['blockers']}, {'r2'})
        self.assertEqual({b['replica'] for b in yi['blockers']}, {'r1'})

        # r2 is truly stopped/drained on 甲 (real stop proof + unbind).
        self.put(dict(op='proof', id='stop-r2', kind='stopped',
                      replica='r2', node='jia', at=11, generation=1))
        self.put(dict(op='bind', id='unbind-r2', kind='unbind',
                      replica='r2', node='jia', generation=1, at=11))
        self.assertEqual(self.verify('jia', now=12, max_age=100)['decision'],
                         'verified')
        self.assertEqual(self.verify('yi', now=12, max_age=100)['reason'],
                         'deprecated_api')

        # W restarts: a brand-new replica r3 is scheduled onto 乙.  The
        # debt follows r3; the workload name alone would have missed it.
        self.usage('u-r3', 'W', DEPRECATED, replica='r3', node_id='yi',
                   generation=1, at=12)
        self.put(dict(op='bind', id='rcpt-r3', replica='r3', workload='W',
                      api=DEPRECATED, node='yi', generation=2, at=12))
        yi_ok, yi_blocks = self.blocker_codes('yi')
        self.assertFalse(yi_ok)
        self.assertEqual({b['replica'] for b in yi_blocks
                          if b['code'] == 'replica_carrying'}, {'r1', 'r3'})
        jia_ok, jia_blocks = self.blocker_codes('jia')
        self.assertTrue(jia_ok, jia_blocks)

    # ------------------------------------------------------------------
    # 4. Scheduling generation lock and receipt idempotency.
    # ------------------------------------------------------------------
    def test_generation_lock_and_idempotent_receipts(self):
        self.node('jia')
        self.usage('u1', 'W', DEPRECATED, replica='r1', node_id='yi', at=10)
        first = self.put(dict(op='bind', id='rcpt-1', replica='r1',
                              node='yi', generation=1, at=10))
        self.assertEqual(first['decision'], 'bound')

        stale = self.put(dict(op='bind', id='rcpt-stale', replica='r1',
                              node='jia', generation=0, at=11))
        self.assertEqual(stale['decision'], 'blocked')
        self.assertEqual(stale['reason'], 'stale_binding_generation')

        # Retrying the same receipt id is a reuse, not a duplicate write.
        retry = self.put(dict(op='bind', id='rcpt-1', replica='r1',
                              node='yi', generation=1, at=10))
        self.assertEqual(retry['decision'], 'reused')
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM placement_bindings WHERE replica='r1'")
            .fetchone()[0], 1)

        stale_intent = self.put(dict(op='intent', id='lease-old',
                                     workload='W', replica='r1',
                                     to_node='jia', generation=0, at=11))
        self.assertEqual(stale_intent['reason'], 'stale_placement_generation')
        # A same-generation acknowledgement is allowed (receipts acknowledge
        # the scheduling epoch they were issued under).
        ok_intent = self.put(dict(op='intent', id='lease-new', workload='W',
                                  replica='r1', from_node='yi', to_node='jia',
                                  generation=1, at=12))
        self.assertEqual(ok_intent['decision'], 'intent_registered')

    # ------------------------------------------------------------------
    # 4b. Ordering / localization hardening found by adversarial review.
    # ------------------------------------------------------------------
    def test_same_minute_opposing_facts_use_global_persistence_order(self):
        # Two physical facts at the same reported minute on one replica:
        # a stop proof is persisted FIRST and a carry receipt LAST.  The
        # fold must use one global event sequence, not per-table rowids
        # (which tied and folded the newest carry away -> unsafe allow).
        self.node('jia')
        self.usage('u-rz', 'W', DEPRECATED, replica='rZ', node_id='jia', at=10)
        self.put(dict(op='proof', id='p-stop', kind='stopped',
                      replica='rZ', node='jia', at=13))
        self.put(dict(op='bind', id='b-carry', replica='rZ', workload='W',
                      api=DEPRECATED, node='jia', at=13))
        allowed, blockers = self.blocker_codes('jia')
        self.assertFalse(allowed, blockers)
        self.assertTrue(any(b['code'] == 'replica_carrying'
                             and b['ref'] == 'b-carry' for b in blockers))
        self.assertEqual(self.verify('jia', now=14, max_age=100)['reason'],
                         'deprecated_api')
        self.plan('wave-tie', max_unavailable=1)
        self.assertEqual(self.release('wave-tie', 't-tie', 'jia', now=14)
                         ['reason'], 'deprecated_api_pending')

        # Reverse persistence order (carry then stop at the same minute)
        # converges to clear: the newest fact is the real stop.
        db2 = connect(str(Path(self.tmp.name) / 'tie2.sqlite'))
        try:
            inv2 = lambda p: inventory.run(db2, p)
            pl2 = lambda p: placement.run(db2, p)
            inv2(dict(op='node', id='jia', architecture='amd64',
                      features=['cgroup2'], generation=1, observed_at=10,
                      version='1.29', zone='z'))
            inv2(dict(op='usage', id='u-rz', workload='W', api=DEPRECATED,
                      generation=1, replica='rZ', node_id='jia', at=10))
            pl2(dict(op='bind', id='b-carry', replica='rZ', workload='W',
                     api=DEPRECATED, node='jia', at=13))
            pl2(dict(op='proof', id='p-stop', kind='stopped',
                     replica='rZ', node='jia', at=13))
            self.assertTrue(placement.qualifies(db2, 'jia', 14, [DEPRECATED]))
        finally:
            db2.close()

    def test_ledger_sequence_order_survives_backdated_event_clock_inversion(self):
        # A clear proof carrying a LATER reported minute is persisted first;
        # a carry proof with an EARLIER reported minute arrives later (late
        # report).  The fold reconciles the newest fact known to the gate
        # (ledger sequence), so the node stays blocked instead of being
        # cleared by the backdated chronological sort.
        self.node('jia')
        self.usage('u-rx', 'W', DEPRECATED, replica='rX', node_id='jia', at=10)
        self.put(dict(op='proof', id='p-stop-late-minute', kind='stopped',
                      replica='rX', node='jia', at=15))
        self.put(dict(op='proof', id='p-carry-backdated', kind='recovered',
                      replica='rX', node='jia', at=14))
        allowed, blockers = self.blocker_codes('jia')
        self.assertFalse(allowed, blockers)
        self.assertTrue(any(b['ref'] == 'p-carry-backdated' for b in blockers))

    def test_terminal_lease_does_not_suppress_fail_closed_net(self):
        # Replica-scoped usage with no observed node and no receipts; an
        # intent/admission lease is later cancelled.  A terminal lease must
        # not make the gate pretend the replica is localized: every node
        # stays conservatively blocked.
        self.node('jia')
        self.node('yi')
        self.usage('u-rx', 'W', DEPRECATED, replica='r-w', generation=1, at=10)
        self.put(dict(op='intent', id='L-canceled', workload='W',
                      replica='r-w', from_node='yi', to_node='jia',
                      generation=2, at=12))
        self.put(dict(op='admit', id='L-canceled', node='jia', at=12))
        self.put(dict(op='cancel', id='L-canceled', at=13))
        for node_id in ('jia', 'yi'):
            allowed, blockers = self.blocker_codes(node_id)
            self.assertFalse(allowed, (node_id, blockers))
            self.assertIn('unlocalized_replica_usage',
                          {b['code'] for b in blockers})

    def test_lease_completes_for_any_movement_vocabulary(self):
        for kind in ('migrate', 'migration', 'relocation'):
            db = connect(str(Path(self.tmp.name) / ('kind-' + kind + '.sqlite')))
            try:
                inventory.run(db, dict(op='node', id='jia', architecture='amd64',
                                       features=['cgroup2'], generation=1,
                                       observed_at=10, version='1.29', zone='z'))
                inventory.run(db, dict(op='node', id='bing', architecture='amd64',
                                       features=['cgroup2'], generation=1,
                                       observed_at=10, version='1.29', zone='q'))
                inventory.run(db, dict(op='usage', id='uW', workload='W',
                                       api=DEPRECATED, generation=1,
                                       replica='r1', node_id='jia', at=10))
                placement.run(db, dict(op='bind', id='b1', replica='r1',
                                       node='jia', generation=1, at=10))
                placement.run(db, dict(op='intent', id='LI', workload='W',
                                       replica='r1', kind=kind,
                                       from_node='jia', to_node='bing',
                                       generation=2, at=11))
                placement.run(db, dict(op='admit', id='LI', node='bing', at=11))
                placement.run(db, dict(op='bind', id='b2', lease='LI',
                                       replica='r1', node='bing', generation=2, at=12))
                placement.run(db, dict(op='proof', id='pRec', lease='LI',
                                       kind='recovered', replica='r1',
                                       node='bing', at=12))
                placement.run(db, dict(op='proof', id='pStop', lease='LI',
                                       kind='stopped', replica='r1',
                                       node='jia', at=13))
                placement.run(db, dict(op='bind', id='bUn', lease='LI',
                                       kind='unbind', replica='r1',
                                       node='jia', generation=3, at=13))
                state = db.execute(
                    "SELECT state FROM placement_leases WHERE id='LI'").fetchone()[0]
                self.assertEqual(state, 'stopped', kind)
                self.assertTrue(placement.qualifies(db, 'jia', 14, [DEPRECATED]), kind)
                self.assertFalse(placement.qualifies(db, 'bing', 14, [DEPRECATED]), kind)
            finally:
                db.close()
        # The vocabulary op name "evacuate" implies an isolate lease.
        result = self.put(dict(op='evacuate', id='L-evac', workload='W',
                               replica='r-ev', from_node='jia', to_node='bing',
                               at=11))
        self.assertEqual(result['decision'], 'intent_registered')
        self.assertEqual(self.db.execute(
            "SELECT kind FROM placement_leases WHERE id='L-evac'").fetchone()[0],
            'isolate')

    def test_api_tag_variant_does_not_sever_lease_link(self):
        # Declared deprecated api is old/v2 while a lease omits api and is
        # stored under the old/v1 default; the replica+workload link must
        # still put the destination under lease risk.
        self.node('jia')
        self.node('yi')
        self.usage('u-v2', 'W', 'old/v2', replica='r-w', node_id='yi', at=10)
        self.put(dict(op='bind', id='rc-v2', replica='r-w', workload='W',
                      api='old/v2', node='yi', generation=1, at=10))
        self.put(dict(op='intent', id='L-tag', workload='W', replica='r-w',
                      from_node='yi', to_node='jia', generation=2, at=12))
        self.put(dict(op='admit', id='L-tag', node='jia', at=12))
        assessment = placement.evaluate_node(self.db, 'jia', 13, ['old/v2'])
        self.assertFalse(assessment['allowed'])
        self.assertTrue(any(b.get('lease_id') == 'L-tag' for b in assessment['blockers']))

    # ------------------------------------------------------------------
    # 5. Migration rejection keeps proven nodes blocked; wave freeze kept.
    # ------------------------------------------------------------------
    def test_migration_rejection_keeps_carrying_node_blocked(self):
        self.seed_canonical()
        self.migration_config('W', 'cfg1')
        rejected = self.migration_verify('m-bad', new_manifest=BAD)
        self.assertEqual(rejected['decision'], 'rejected')
        self.assertEqual(
            self.db.execute("SELECT state FROM migrations WHERE id='m-bad'")
            .fetchone()[0], 'rejected')

        # Placement truth is unchanged: 乙 still carries the proven old use.
        self.assertEqual(self.verify('yi', now=12, max_age=100)['reason'],
                         'deprecated_api')
        self.assertTrue(placement.qualifies(self.db, 'jia', 12, [DEPRECATED]))

        # The existing wave-level migration freeze still holds for every
        # release attempt, while the placement layer would scope precisely.
        self.plan('wave-reject', max_unavailable=1)
        release = self.release('wave-reject', 't-jia', 'jia', now=13)
        self.assertEqual(release['reason'], 'migration_failed')

    # ------------------------------------------------------------------
    # 6. Rollback restores old-API debt on the real carrying node and the
    #    historical verify/release receipts are not rewritten.
    # ------------------------------------------------------------------
    def test_rollback_revives_debt_on_carrying_node_and_keeps_history(self):
        # 甲 is the node carrying W's old replica in this treatment.
        self.node('jia')
        self.node('yi')
        self.usage('u-w', 'W', DEPRECATED, replica='r1', node_id='jia', at=10)
        self.put(dict(op='bind', id='rcpt-jia', replica='r1', workload='W',
                      api=DEPRECATED, node='jia', generation=1, at=10))

        blocked_before = self.verify('jia', now=12, max_age=100)
        self.assertEqual(blocked_before['reason'], 'deprecated_api')
        self.assertEqual(self.verify('yi', now=12, max_age=100)['decision'],
                         'verified')

        # Treatment one: migrate the interface first; the old workload
        # stays on 甲.
        self.migration_config('W', 'cfg1')
        migrated = self.migration_verify('m1', new_manifest=GOOD)
        self.assertEqual(migrated['decision'], 'verified')
        self.assertEqual(
            self.db.execute("SELECT state FROM api_usage WHERE id='u-w'")
            .fetchone()[0], 'migrated')
        self.assertEqual(self.verify('jia', now=13, max_age=100)['decision'],
                         'verified')

        anchor = migration.run(self.db, dict(
            op='anchor', id='a1', migration='m1', node='jia',
            node_version='1.29', config_version='cfg1'))
        self.assertEqual(anchor['decision'], 'ready')

        self.plan('wave-up', target='1.30', max_unavailable=1)
        self.assertEqual(self.release('wave-up', 't1', 'jia', now=13)
                         ['decision'], 'released')
        self.assertEqual(wave.run(self.db, dict(
            op='probe', id='wave-up', transition='t1', probe='p1',
            generation=1, target='1.30', at=14, healthy=True))['decision'],
            'healthy')
        self.assertEqual(wave.run(self.db, dict(
            op='finish', id='wave-up', transition='t1'))['decision'],
            'complete')

        # Rollback restores config, node version and the old usage state.
        rolled = migration.run(self.db, dict(op='rollback', id='a1'))
        self.assertEqual(rolled['decision'], 'rolled_back', rolled)
        self.assertEqual(
            self.db.execute("SELECT state FROM api_usage WHERE id='u-w'")
            .fetchone()[0], 'observed')
        self.assertEqual(
            self.db.execute("SELECT version FROM nodes WHERE id='jia'")
            .fetchone()[0], '1.29')
        config_row = self.db.execute(
            "SELECT version,state FROM workload_configs WHERE workload='W'").fetchone()
        self.assertEqual(tuple(config_row), ('cfg1', 'restored'))

        # Proven old use re-blocks the SAME carrying node (replica r1@jia),
        # and a fresh wave release is refused at its start point.
        assessment = placement.evaluate_node(self.db, 'jia', 15, [DEPRECATED])
        allowed, blockers = assessment['allowed'], assessment['blockers']
        self.assertFalse(allowed)
        self.assertTrue(any(b.get('replica') == 'r1' and b['node'] == 'jia'
                            for b in blockers))
        reverify = self.verify('jia', now=15, max_age=100)
        self.assertEqual(reverify['reason'], 'deprecated_api')

        self.plan('wave-again', target='1.30', max_unavailable=1)
        again = self.release('wave-again', 't2', 'jia', now=16)
        self.assertEqual(again['decision'], 'blocked')
        self.assertEqual(again['reason'], 'deprecated_api_pending')
        self.assertTrue(any(b.get('replica') == 'r1' for b in again['blockers']))

        # History was not rewritten: the minute-12 blocked decision and the
        # minute-13 verified decision both remain in the evidence ledger.
        inv = self.inventory_decisions()
        early = [d for d in inv if d['input'].get('now') == 12
                 and d['input'].get('id') == 'jia']
        later = [d for d in inv if d['input'].get('now') == 13
                 and d['input'].get('id') == 'jia']
        self.assertEqual(early[0]['result']['decision'], 'blocked')
        self.assertEqual(early[0]['result']['reason'], 'deprecated_api')
        self.assertEqual(later[0]['result']['decision'], 'verified')
        rollback_events = [r for r in self.db.execute(
            "SELECT event FROM evidence WHERE subsystem='migration' "
            "AND event='rollback'").fetchall()]
        self.assertEqual(len(rollback_events), 1)

    # ------------------------------------------------------------------
    # 7. The two duty-officer-approved legal treatments produce different
    #    real service paths and different released node sets.
    # ------------------------------------------------------------------
    def test_path_one_interface_migration_unblocks_both_nodes_and_changes_config(self):
        self.seed_canonical()  # W old replica on 乙; 甲 runs new workloads
        self.assertEqual(self.verify('jia', now=12, max_age=10)['decision'],
                         'verified')
        self.assertEqual(self.verify('yi', now=12, max_age=10)['reason'],
                         'deprecated_api')

        # App team completes the interface migration; W keeps running on 乙.
        self.migration_config('W', 'cfg1')
        migrated = self.migration_verify('m-path1', new_manifest=GOOD,
                                         new_config_version='cfg2')
        self.assertEqual(migrated['decision'], 'verified')
        config = self.db.execute(
            "SELECT version,state FROM workload_configs WHERE workload='W'").fetchone()
        self.assertEqual(tuple(config), ('cfg2', 'active'))

        # Both nodes now qualify.
        self.assertEqual(self.verify('yi', now=13, max_age=10)['decision'],
                         'verified')
        self.assertEqual(self.verify('jia', now=13, max_age=10)['decision'],
                         'verified')

        self.plan('wave-path1', target='1.30', max_unavailable=2)
        r_jia = self.release('wave-path1', 't-jia', 'jia', now=13)
        r_yi = self.release('wave-path1', 't-yi', 'yi', now=13)
        self.assertEqual(r_jia['decision'], 'released', r_jia)
        self.assertEqual(r_yi['decision'], 'released', r_yi)
        released = {r[0] for r in self.db.execute(
            "SELECT node_id FROM transitions WHERE wave_id='wave-path1'").fetchall()}
        self.assertEqual(released, {'jia', 'yi'})
        self.assertTrue(placement.qualifies(self.db, 'jia', 13, [DEPRECATED]))
        self.assertTrue(placement.qualifies(self.db, 'yi', 13, [DEPRECATED]))

    def test_path_two_isolate_old_workload_to_quarantine_releases_only_source(self):
        # Abstract treatment topology from the spec: W's old replica is on
        # 甲; 乙 is clean; 丙 is the isolated node outside this upgrade round.
        self.node('jia', zone='z')
        self.node('yi', zone='z')
        self.node('bing', zone='quarantine')
        self.usage('u-w', 'W', DEPRECATED, replica='r1', node_id='jia', at=10)
        # 甲 also runs a supported new-interface workload.
        self.usage('u-new', 'Wnew', NEW_API, replica='rn', node_id='jia', at=10)
        self.put(dict(op='bind', id='rcpt-jia', replica='r1', workload='W',
                      api=DEPRECATED, node='jia', generation=1, at=10))
        self.assertEqual(self.verify('jia', now=12, max_age=100)['reason'],
                         'deprecated_api')

        # Platform team evacuates W to the quarantine node via a lease:
        # intent -> destination admission -> receipt -> recovery proof at
        # 丙 (service stays up) -> real stop/unbind proof at 甲.
        intent = self.put(dict(
            op='intent', id='lease-isolate', workload='W', replica='r1',
            api=DEPRECATED, kind='isolate', from_node='jia', to_node='bing',
            generation=2, at=11, approver='duty-lead', approved_at=11))
        self.assertEqual(intent['decision'], 'intent_registered')
        self.assertEqual(self.put(dict(
            op='admit', id='lease-isolate', node='bing', at=11))['decision'],
            'admitted')
        self.assertEqual(self.put(dict(
            op='bind', id='rcpt-bing', lease='lease-isolate', replica='r1',
            node='bing', generation=2, at=12))['decision'], 'bound')
        recovered = self.put(dict(
            op='proof', id='proof-bing-recover', lease='lease-isolate',
            kind='recovered', replica='r1', node='bing', at=12))
        self.assertEqual(recovered['state'], 'carrying')

        # During the overlap BOTH nodes carry an old replica (dual location).
        self.assertFalse(placement.qualifies(self.db, 'jia', 12, [DEPRECATED]))
        self.assertFalse(placement.qualifies(self.db, 'bing', 12, [DEPRECATED]))

        # Only after the old replica is really stopped on 甲 does 甲 clear.
        self.put(dict(op='proof', id='proof-jia-stop', lease='lease-isolate',
                      kind='stopped', replica='r1', node='jia', at=13))
        unbound = self.put(dict(
            op='bind', id='rcpt-jia-unbind', lease='lease-isolate',
            kind='unbind', replica='r1', node='jia', generation=3, at=13))
        self.assertEqual(unbound['state'], 'stopped')
        lease = self.db.execute(
            "SELECT state,close_reason FROM placement_leases WHERE id='lease-isolate'").fetchone()
        self.assertEqual(tuple(lease), ('stopped', 'replica_relocated'))

        self.assertTrue(placement.qualifies(self.db, 'jia', 14, [DEPRECATED]))
        self.assertFalse(placement.qualifies(self.db, 'bing', 14, [DEPRECATED]))
        self.assertEqual(self.verify('jia', now=14, max_age=100)['decision'],
                         'verified')

        self.plan('wave-jia', target='1.30', max_unavailable=1)
        # Release without an explicit deprecated_api: scope is derived from
        # the persisted inventory.verify declaration; new/v2 usage is ignored.
        released = self.release('wave-jia', 't-jia', 'jia', now=14)
        self.assertEqual(released['decision'], 'released', released)

        # The quarantine node remains blocked and must not get a release.
        blocked_bing = self.release('wave-jia', 't-bing', 'bing', now=14)
        self.assertEqual(blocked_bing['decision'], 'blocked')
        self.assertEqual(blocked_bing['reason'], 'deprecated_api_pending')
        self.assertTrue(any(b.get('replica') == 'r1' and b['node'] == 'bing'
                             for b in blocked_bing['blockers']))

        released_nodes = [r[0] for r in self.db.execute(
            "SELECT node_id FROM transitions").fetchall()]
        self.assertEqual(released_nodes, ['jia'])
        # Path two changes no migration configuration: W has no config row
        # and the old API usage is still observed.
        self.assertIsNone(
            self.db.execute(
                "SELECT version FROM workload_configs WHERE workload='W'")
            .fetchone())
        self.assertEqual(
            self.db.execute("SELECT state FROM api_usage WHERE id='u-w'")
            .fetchone()[0], 'observed')
        # The full movement evidence survives for audit.
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM placement_proofs").fetchone()[0], 2)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM placement_bindings").fetchone()[0], 3)

    # ------------------------------------------------------------------
    # 8. Compatibility and scope edge cases.
    # ------------------------------------------------------------------
    def test_legacy_unlocalized_usage_stays_conservative_global_block(self):
        self.node('n')
        self.node('n2')
        self.usage('u-legacy', 'web', DEPRECATED, generation=1)
        first = self.verify('n', now=12, max_age=100)
        second = self.verify('n2', now=12, max_age=100)
        self.assertEqual(first['reason'], 'deprecated_api')
        self.assertEqual(second['reason'], 'deprecated_api')
        self.assertIn('legacy_unlocalized_usage',
                      {b['code'] for b in first['blockers']})

    def test_supported_api_usage_does_not_block_wave(self):
        self.node('jia')
        self.usage('u-new', 'Wnew', NEW_API, replica='rn', node_id='jia', at=10)
        self.put(dict(op='bind', id='rcpt-new', replica='rn', workload='Wnew',
                      api=NEW_API, node='jia', generation=1, at=10))
        # Declaring old/v1 as the deprecated API finds no old debt.
        self.assertEqual(self.verify('jia', now=12, max_age=10)['decision'],
                         'verified')
        self.plan('wave-new', max_unavailable=1)
        # Wave payload omits deprecated_api; the declared scope comes from
        # the inventory verification evidence and excludes new/v2.
        result = self.release('wave-new', 't-new', 'jia', now=12)
        self.assertEqual(result['decision'], 'released', result)

    def test_verify_request_cannot_self_report_placement(self):
        self.seed_canonical()
        # The verify payload names only the subject node and the declared
        # deprecated API.  Extra self-reported placement claims must be
        # ignored: 甲 is still clean because persisted facts localize W to 乙.
        result = inventory.run(self.db, dict(
            op='verify', id='jia', now=12, max_age=10,
            architecture='amd64', features=['cgroup2'],
            deprecated_api=DEPRECATED,
            placements=[{'replica': 'r-w', 'node': 'jia'}],
            bindings=[{'replica': 'r-w', 'node_id': 'jia'}],
            carrying_nodes=['jia']))
        self.assertEqual(result['decision'], 'verified', result)
        # Conversely a forged node list cannot move the real debt onto 甲 in
        # a wave release either; the persisted lease/receipt truth governs.
        self.plan('wave-forge', max_unavailable=1)
        released = wave.run(self.db, dict(
            op='release', id='wave-forge', transition='t-forge', node='jia',
            now=12, nodes=['yi'], workloads=['W']))
        self.assertEqual(released['decision'], 'released', released)

    def test_placement_evaluate_entrypoint_and_aliases(self):
        self.seed_canonical()
        result = self.put(dict(op='node_status', node_id='jia',
                               deprecated_api=DEPRECATED, at=12))
        self.assertIn('allowed', result)
        self.assertTrue(result['allowed'])
        result_yi = self.put(dict(op='check', **{'node': 'yi',
                                                 'apis': [DEPRECATED]}))
        self.assertFalse(result_yi['allowed'])
        with self.assertRaises(ValueError):
            placement.run(self.db, dict(op='does-not-exist'))

    # ------------------------------------------------------------------
    # 9. Evidence replay reconstructs the placement ledger exactly.
    # ------------------------------------------------------------------
    def test_placement_flow_replays_without_divergence(self):
        self.seed_canonical()
        self.verify('jia', now=12, max_age=10)
        self.put(dict(op='intent', id='lease-r', workload='W', replica='r-w',
                      api=DEPRECATED, from_node='yi', to_node='jia',
                      generation=2, at=12, approver='lead'))
        self.put(dict(op='admit', id='lease-r', node='jia', at=12))
        self.put(dict(op='proof', id='proof-r', kind='recovered',
                      lease='lease-r', replica='r-w', node='jia', at=14))
        self.put(dict(op='bind', id='receipt-r', lease='lease-r',
                      replica='r-w', node='jia', generation=2, at=15))
        self.plan('wave-r', max_unavailable=1)
        self.release('wave-r', 't-r', 'jia', now=13)
        # The blocked release is a decision event too; replay must reproduce
        # its blocked result and every ledger table.
        result = replay(self.path, {
            'inventory': inventory, 'wave': wave,
            'migration': migration, 'placement': placement})
        self.assertTrue(result['verified'], result['divergences'])
        self.assertGreaterEqual(result['decision_count'], 6)


if __name__ == '__main__':
    unittest.main()
