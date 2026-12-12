"""Disposable synthetic P2WSH gate. Never an application release authorization."""
from dataclasses import replace
from pathlib import Path
import json
import secrets
import sys
import tempfile

from authority import Session, digest, fixture, w5
from boundary import check, _pipe
from lifecycle import CORE, restart
from espressovm.policy import evaluate_terminal_settlement
from espressovm.regtest import IsolatedRegtestNode, verify_pinned_pqsb


def run(node, binary, native, root):
    from qsb2 import ecc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    results = {}
    for case in ("swap", "invalid", "substitute", "timeout", "release"):
        _, pay = node.new_spk("claimant")
        _, back = node.new_spk("challenger")
        keys = [int.from_bytes(secrets.token_bytes(31), "big")+1 for _ in range(3)]
        pubs = [ecc.compress(ecc.mul(x)) for x in keys]
        assert len(set(pubs)) == 3
        base = fixture()
        context = w5.canonical(dict(template=digest(base.encode()), funded=100000,
            output=97500, release=pay.hex(), recovery=back.hex(), sequences=[0,6,12],
            pubkeys=[p.hex() for p in pubs], profile="regtest/p2wsh/v1"))
        s = Session(binary, context, "swap" if case == "swap" else "and")
        script = (b"\x63\xa8\x20"+s.locks[0]+b"\x88\x21"+pubs[0]+b"\xac"
                  b"\x67\x63\x56\xb2\x75\xa8\x20"+s.locks[1]+b"\x88\x21"+pubs[1]+b"\xac"
                  b"\x67\x5c\xb2\x75\x21"+pubs[2]+b"\xac\x68\x68")
        if case == "swap":
            try:
                s.register(root, script, digest(context))
            except RuntimeError as error:
                assert str(error) == "refuse before funding"
                s.retire()
                results[case] = "denied_before_funding"
                continue
            raise RuntimeError("swapped setup")
        s.register(root, script, digest(context))
        txid, vout, funding, _ = node.fund_p2wsh(script, 100000, p2wsh_address, parse_tx)
        live = node.call("gettxout", txid, vout)
        assert round(live["value"]*1e8) == 100000 and live["scriptPubKey"]["hex"] == funding.hex()
        txs = []
        for seq, dest in zip((0,6,12), (back,pay,back)):
            tx = Tx()
            tx.inputs = [Input(txid, vout, sequence=seq)]
            tx.outputs = [(97500, dest)]
            txs.append(tx)

        def wire(branch, sig, label=None):
            tx = txs[branch]
            stack = [[sig,label,b"\1"],[sig,label,b"\1",b""],[sig,b"",b""]][branch]
            tx.inputs[0].witness = stack+[script]
            return tx.serialize().hex()

        # Setup auditor has both labels and no signatures. No presigned spend.
        for j in range(3):
            assert not node.relay(wire(j, b"", s.pair[j] if j < 2 else None))["allowed"]
        template = txs[1].serialize(witness=False)
        decoded = node.call("decoderawtransaction", template.hex(), False)
        [vin], [out] = decoded["vin"], decoded["vout"]
        assert (decoded["version"], decoded["locktime"], vin["sequence"]) == (2,0,6)
        assert (vin["txid"], vin["vout"]) == (txid,vout)
        assert round(out["value"]*1e8) == 97500 and out["scriptPubKey"]["hex"] == pay.hex()
        p = replace(base.policy, funded_outpoint=(txid,vout), funded_script_pubkey_hex=funding.hex(),
                    honest_beneficiary_spk_hex=pay.hex(), recovery_beneficiary_spk_hex=back.hex(),
                    expected_recovery_payout_sats=97500)
        t = replace(base.tx, inputs=((txid,vout),), outputs=((97500,pay.hex()),),
                    committed_script_sha256=digest(funding), policy_digest=p.digest(),
                    tx_bytes_sha256=digest(template))
        r = replace(base, policy=p, tx=t, statement=replace(base.statement,
                    policy_digest=p.digest())).reanchor()
        if case == "invalid":
            r = replace(r, statement=replace(r.statement, claimed_state_root_hex="77"*32))
        request = r.encode()+b"".join(tx.serialize(witness=False) for tx in txs)
        if case == "timeout":
            assert s.claim("crash", request) == 11
            s.retire()
            assert s.claim("claim", request) == 10
            branch, label, kind = 2, None, "retired"
        else:
            peer = _pipe(native,"prove",fixture(1).encode() if case == "substitute" else r.encode())
            kind = check(native,r,peer)
            assert kind == ("accept" if case == "release" else "crypto")
            policy_ok = evaluate_terminal_settlement(p,t,is_honest_claim=True,
                                                     confirmed=False).policy_conformed
            assert policy_ok
            bits = bytes([kind == "accept", policy_ok])
            grant = s.decide(bits, request)
            for wrong in [(1-grant[0], *grant[1:]), (grant[0], grant[1], bytes(32))]:
                try:
                    s.authorize(wrong, request)
                except ValueError:
                    continue
                raise RuntimeError("invalid grant")
            branch, label = s.authorize(grant, request)
            assert branch == int(case == "release")
            assert s.claim("claim", bits+request) == 10
            try:
                s.authorize(grant, request)
            except RuntimeError:
                pass
            else:
                raise RuntimeError("grant replay")
        chosen = txs[branch]
        sig = ecc.der(*ecc.sign(keys[branch], chosen.bip143_digest(0,script,100000)))
        delay = (0,6,12)[branch]
        if delay:
            premature = node.relay(wire(branch,sig,label))
            assert not premature["allowed"] and "non-BIP68-final" in premature["reject-reason"]
            node.call("generatetoaddress", delay-1, node.miner_addr)
        if branch < 2:
            assert not node.relay(wire(branch,sig,s.pair[1-branch]))["allowed"]
        assert not node.relay(wire(branch,b"",label))["allowed"]
        spend = wire(branch,sig,label)
        assert node.relay(spend)["allowed"]
        mined, tip, _ = node.mine_tx(spend)
        assert mined and not node.relay(spend)["allowed"]
        assert node.call("gettxout", txid, vout) is None
        if case == "release":
            restart(node)
            assert node.call("getbestblockhash") == tip
            node.call("invalidateblock",tip)
            assert node.call("gettxout",txid,vout,False) is not None
            assert s.claim("claim",bits+request) == 10
            node.call("reconsiderblock",tip)
            assert node.call("getbestblockhash") == tip and node.call("gettxout",txid,vout) is None
        node.check_isolation_still_holds()
        results[case] = dict(native=kind, branch=branch, confirmed=True, sequence=delay)
    return dict(cases=results, core=node.binary_sha256, setup_unsigned_denied=12,
                mature_unsigned_denied=4, wrong_label_denied=3, premature_denied=2,
                restart_reorg=True, settlement_authorized=False)


if __name__ == "__main__":
    verify_pinned_pqsb(Path(sys.argv[3]))
    with tempfile.TemporaryDirectory() as tmp:
        node = IsolatedRegtestNode(expected_binary_sha256=CORE)
        try:
            print("PQGC06 D",json.dumps(run(node,sys.argv[1],sys.argv[2],Path(tmp)),sort_keys=True))
        finally:
            node.stop()
