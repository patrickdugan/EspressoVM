"""Regtest-only opt-in grouped-tag holding adapter for the existing dispute fixture."""
import argparse
import json
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

from holding_policy import Domain, require, validate_domains, validate_payment

HERE = Path(__file__).resolve().parent
for sibling in ('espressovm-01', 'pqsb-06', 'jb-pqvm-02', 'jb-pqvm-04'):
    sys.path.insert(0, str(HERE.parent / sibling))

from verify_upstream import verify
from disclosure_ledger import Ledger, create, fingerprint


class HoldingAdapter:
    def __init__(self, profile, ledger, solver_path):
        self.profile = profile
        self.ledger = ledger
        self.solver_path = str(solver_path)
        self.domains = {}
        self.pids = {}
        self.released = None
        self.confirmed_once = False
        self.reorg_checked = False

    def make(self):
        from qsb2.p2wsh_tags import TagLock
        lock = TagLock.level(self.profile)
        return lock, lock.script

    def register(self, choices, pairs, amount, other_commitments):
        require(not self.domains and len(choices) == len(pairs) == 2, 'unexpected graph registration')
        ds = []
        for c, (lock, script) in zip(choices, pairs, strict=True):
            parent = c['dis_tx_tpl']
            require(not any(i.script_sig for i in parent.inputs), 'unexpected parent scriptSig')
            d = Domain((parent.txid(), 0), amount, script, tuple(lock.coms))
            require(parent.outputs[0] == (amount, d.spk), 'planned output mismatch')
            ds.append(d)
        validate_domains(ds, other_commitments)
        for d in ds:
            scope = f'{d.outpoint[0]}:{d.outpoint[1]}:{d.spk.hex()}'
            self.pids[d.outpoint] = self.ledger.register(scope, d.commitments)
            self.domains[d.outpoint] = d

    def sign(self, node, tx, lock, script, expected_parent, expected_amount, expected_spk):
        from qsb2 import model, solver
        require(self.released is None, 'one sweep per fixture')
        outpoint = (expected_parent, 0)
        d = self.domains[outpoint]
        require(d.script == script == lock.script and d.commitments == tuple(lock.coms), 'wrong holding lock')
        live = node.call('gettxout', *outpoint, False)
        require(live is not None, 'holding output is not confirmed and unspent')
        live_sats = Decimal(str(live['value'])) * 100000000
        require(live_sats == live_sats.to_integral_value(), 'nonintegral amount')
        live_spk = bytes.fromhex(live['scriptPubKey']['hex'])

        def payment():
            return validate_payment(d, [(i.txid,i.vout) for i in tx.inputs], tx.outputs,
                                    int(live_sats), live_spk, expected_amount, expected_spk)
        fee = payment()
        require(solver.is_cpu(self.solver_path), 'only CPU solver allowed')
        started = time.monotonic()
        sol, tries, _ = solver.search(lock, tx, d.amount, self.solver_path)
        require(sol is not None, 'no signing solution')
        tx.inputs[0].witness = lock.witness(tx, d.amount, sol)
        require(tx.inputs[0].witness[-1] == script, 'witnessScript mismatch')
        require(payment() == fee and not tx.inputs[0].script_sig, 'payment changed')
        require(model.run(script, tx.inputs[0].witness[:-1], tx, 0, d.amount, legacy=False)[0],
                'local model did not accept')
        require(not model.p2wsh_relay_rules(tx.inputs[0].witness), 'witness resource violation')
        require(0 < lock.left <= lock.cutoff, 'arrangement cap exceeded')
        raw = tx.serialize()
        pid = self.pids[outpoint]
        require(self.ledger.reserve(pid, raw) == 'reserved', 'reservation failed')
        require(self.ledger.reserve(pid, raw) == 'exact-replay', 'idempotent reservation failed')
        self.released = (pid, fingerprint(raw))
        return {'tries': tries, 'seconds': round(time.monotonic()-started,3),
                'arrangements': lock.left, 'fee_sats': fee, 'vsize': tx.vsize()}

    def confirmed(self, tx):
        require(self.released is not None, 'confirmation before reservation')
        pid, digest = self.released
        require(fingerprint(tx.serialize()) == digest, 'reserved bytes changed')
        require(self.ledger.observe(pid, tx.serialize()) == 'matched', 'unexpected disclosure')
        self.ledger.chain_event(pid, 'confirmed')
        self.confirmed_once = True

    def reorg(self):
        require(self.confirmed_once, 'missing confirmation')
        pid, digest = self.released
        self.ledger.chain_event(pid, 'reorg')
        require(self.ledger.state(pid) == (digest, 0), 'reservation lost across reorg')
        for other in self.pids.values():
            if other != pid:
                require(self.ledger.state(other) == (None, 0), 'unused alternative changed')
        self.reorg_checked = True

    def receipt(self):
        require(len(self.pids) == 2 and self.confirmed_once and self.reorg_checked,
                'incomplete holding lifecycle')
        return {'planned_domains': 2, 'reserved_domains': 1,
                'unused_alternatives': 1, 'exact_replay_checked': True,
                'reorg_reservation_retained': True,
                'scope': 'local fixture ledger, not globally mediated egress or rollback resistance'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('upstream', type=Path)
    p.add_argument('solver', type=Path)
    p.add_argument('--level', type=int, choices=(72, 80), required=True)
    args = p.parse_args()
    verify(args.upstream)
    from core_node import CoreNode
    from hybrid_option_b_dispute import run_hybrid_dispute_suite
    app = args.upstream.resolve() / 'pqai-btc-everything' / 'implementation-app'
    require(args.solver.resolve().parent == app/'solver', 'solver outside pinned upstream')
    with tempfile.TemporaryDirectory(prefix='espressovm02-') as tmp:
        path = Path(tmp)/'ledger.sqlite'
        create(path)
        ledger = Ledger(path)
        node = None
        try:
            adapter = HoldingAdapter(args.level, ledger, args.solver.resolve())
            node = CoreNode(port=18886, acceptnonstdtxn=0, extra=('-connect=0','-networkactive=0'))
            require(node.call('getblockchaininfo')['chain'] == 'regtest', 'wrong chain')
            net = node.call('getnetworkinfo')
            require(net['networkactive'] is False and net['version'] == 310100, 'wrong node')
            require(node.verify_standardness_enforced()['nonstd_probe_rejected'], 'policy disabled')
            res = run_hybrid_dispute_suite(app, node, holding_adapter=adapter)
            require(bool(res['checks']) and all(res['checks'].values()), 'graph regression')
            result = {'level': args.level, 'checks': res['checks'],
                      'budgets': res['script_budgets'],
                      'sweep': res['two_stage_hybrid_trace']['sweep_search'],
                      'holding_lifecycle': adapter.receipt(),
                      'evidence': 'isolated Core 31.1 fixture; no deployed security claim'}
            print(json.dumps(result, indent=2, sort_keys=True))
        finally:
            if node is not None:
                node.stop()
            ledger.close()


if __name__ == '__main__':
    main()
