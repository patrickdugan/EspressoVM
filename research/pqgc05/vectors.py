"""Caller-side compilation of public records. No verification decision crosses the ABI."""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import sys

from espressovm import pqgc_statement_reference as ref
from espressovm.artifact_admission import statement_context
from espressovm.policy import SettlementPolicy, TransactionCommitment
from espressovm.proof_system import ProofStatement


@dataclass(frozen=True)
class Records:
    statement: ProofStatement
    policy: SettlementPolicy
    tx: TransactionCommitment
    network: str
    trusted_id: str
    anchor: str

    def oracle(self):
        return ref.check_reference(
            self.statement, self.policy, self.tx, network=self.network,
            trusted_statement_id=self.trusted_id, trusted_expected_root=self.anchor,
            supplied_public_bytes=ref.encode_public_words(self.statement, network=self.network))

    def metadata(self):
        return ref.ROOT_DOMAIN + ref.canonical(dict(
            network=self.network, statement_id=self.trusted_id,
            policy_digest=self.policy.digest(), transaction=asdict(self.tx)))

    def reanchor(self):
        # Test generator only. Deliberately let bad transactions have matching hashes.
        root = sha256(self.metadata()).hexdigest()
        return replace(self, anchor=root, statement=replace(
            self.statement, claimed_state_root_hex=root, expected_state_root_hex=root))

    def encode(self):
        """Trusted verifier input, never read from a proof or producer manifest."""
        p, tx, s = self.policy, self.tx, self.statement
        ref.require(type(p) is SettlementPolicy and type(tx) is TransactionCommitment,
                    "record_types")
        for name in (p.policy_id, p.successor_policy_id, self.trusted_id, tx.stage, tx.branch):
            ref.identifier(name)
        ref.require(type(tx.inputs) is tuple and len(tx.inputs) == 1 and
                    type(tx.outputs) is tuple and len(tx.outputs) == 1 and
                    type(tx.outputs[0]) is tuple and len(tx.outputs[0]) == 2, "shape")
        amount, script = tx.outputs[0]
        for spk in (p.funded_script_pubkey_hex, p.honest_beneficiary_spk_hex,
                    p.recovery_beneficiary_spk_hex, script):
            ref.script(spk)
        ref.hex32(tx.tx_bytes_sha256)
        ref.hex32(tx.committed_script_sha256)
        raw = ref.encode_public_words(s, network=self.network)
        ref.f128_words(raw)
        out = bytearray(raw + ref.hex32(self.anchor) + ref.hex32(tx.policy_digest))
        for i, n in enumerate((p.expected_honest_payout_sats, amount, p.funded_amount_sats,
                  p.expected_recovery_payout_sats, p.max_fee_sats,
                  tx.csv_delay_blocks, p.dispute_window_blocks)):
            ref.uint(n, 65535 if i >= 5 else ref.MAX_MONEY)
            out.extend(n.to_bytes(16, "little"))
        for point, beneficiary in ((p.funded_outpoint, p.honest_beneficiary_spk_hex),
                                   (tx.inputs[0], script)):
            ref.outpoint(point)
            ref.require(len(beneficiary) == 44, "profile_requires_22_byte_beneficiary")
            out.extend(ref.hex32(point[0]) + point[1].to_bytes(16, "little"))
            out.extend(bytes.fromhex(beneficiary).ljust(32, b"\0"))
        for name in (p.successor_policy_id, tx.stage, tx.branch):
            ref.require(len(name) <= 16, "route_width")
            out.extend(name.encode("ascii").ljust(16, b"\0"))
        for message in (
            ref.canonical(statement_context(s, network=self.network)) + b"\n",
            ref.ID_DOMAIN + self.trusted_id.encode("ascii"),
            ref.canonical(asdict(p)), self.metadata(),
        ):
            out.extend(len(message).to_bytes(4, "little") + message)
        ref.require(len(out) <= 8192, "profile_capacity")
        return bytes(out)


def fixture(i=0):
    pay = 97500 - i
    policy = SettlementPolicy(
        "pqgc05-owned-policy", (f"{17+i:02x}"*32, i), 100000, "0020"+"aa"*32,
        "0014"+"bb"*20, "0014"+"cc"*20, pay, 97000, 3000, 6)
    tx = TransactionCommitment(
        "terminal", "release", (policy.funded_outpoint,),
        ((pay, policy.honest_beneficiary_spk_hex),), 6+i, "aa"*32,
        policy.digest(), f"{221+i:02x}"*32)
    name = "pqgc05-owned-claim" if not i else f"pqgc05-owned-case{i}"
    net = "regtest" if i < 3 else "staging"
    root = ref.terminal_metadata_root(policy, tx, name, net)
    return Records(ProofStatement(name, policy.digest(), root, root, pay),
                   policy, tx, net, name, root)


def negatives(r):
    bad = "77"*32
    for field, value in (("statement_id", "pqgc05-other-claim"), ("policy_digest", bad),
                         ("claimed_state_root_hex", bad), ("expected_state_root_hex", bad),
                         ("payout_amount_sats", 97501)):
        yield field, replace(r, statement=replace(r.statement, **{field: value}))
    yield "both_roots", replace(r, statement=replace(
        r.statement, claimed_state_root_hex=bad, expected_state_root_hex=bad))
    yield "anchor", replace(r, anchor=bad)
    yield "network", replace(r, network="staging")
    for name, changes in (
        ("outpoint", dict(inputs=((bad, 0),))),
        ("vout", dict(inputs=(("11"*32, 1),))),
        ("beneficiary", dict(outputs=((97500, "0014"+"cc"*20),))),
        ("output", dict(outputs=((97499, "0014"+"bb"*20),))),
        ("csv", dict(csv_delay_blocks=5)),
        ("route", dict(branch="recovery")),
        ("tx_policy", dict(policy_digest=bad)),
    ):
        yield name, replace(r, tx=replace(r.tx, **changes)).reanchor()
    for key, value in (("max_fee_sats", 2499), ("funded_amount_sats", 97500),
                       ("dispute_window_blocks", 0), ("expected_recovery_payout_sats", 0)):
        p = replace(r.policy, **{key: value})
        yield key, replace(r, policy=p, statement=replace(r.statement, policy_digest=p.digest()),
                           tx=replace(r.tx, policy_digest=p.digest())).reanchor()


def generate(path):
    path.mkdir(exist_ok=True)
    rows = {}
    valid = [fixture(i) for i in range(4)]
    assert len({r.anchor for r in valid}) == 4
    for name, record in ([(f"valid{i}", r) for i, r in enumerate(valid)] +
                         list(negatives(valid[0]))):
        data = record.encode()
        try:
            ok = record.oracle().reference_relation_satisfied
        except ref.ContractError:
            ok = False
        assert ok == name.startswith("valid"), name
        rows[name] = dict(reference=ok, public_sha256=sha256(data[:192]).hexdigest(),
                          verifier_input_sha256=sha256(data).hexdigest())
        (path / (name + ".bin")).write_bytes(data)
    assert rows["valid0"]["public_sha256"] == (
        "1e2ad122350d182f9bd426baff7c82dc190ddcb26602c31bc8f79919c1749c3f")
    print(json.dumps(rows, sort_keys=True, indent=2))


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
