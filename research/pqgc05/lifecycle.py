"""Disposable wallet-owned BIP68 control. No proof can authorize a signature."""
import base64
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from espressovm.policy import evaluate_terminal_settlement
from espressovm.regtest import IsolatedRegtestNode
from vectors import fixture

CORE = "986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08"


def restart(node):
    node.call("stop")
    node.proc.wait(timeout=30)
    node.wallet = None
    node.proc = subprocess.Popen([str(node.binary), *node.flags],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(180):
        try:
            cookie = Path(node.datadir) / "regtest" / ".cookie"
            node.auth = base64.b64encode(cookie.read_bytes()).decode("ascii")
            node.call("getblockcount")
            break
        except (OSError, RuntimeError, ValueError):
            time.sleep(0.25)
    node.check_isolation_still_holds()
    assert node.call("getblockchaininfo")["chain"] == "regtest"


def prove(a, b):
    with tempfile.TemporaryDirectory() as d:
        paths = [Path(d) / name for name in ("prover", "verifier")]
        for path, record in zip(paths, (a, b)):
            path.write_bytes(record.encode())
        return subprocess.check_output([sys.argv[1], "--pair", *paths], text=True,
                                       timeout=300).strip()


def run(node):
    initial = fixture()
    address, funding = node.new_spk("funding")
    dest, beneficiary = node.new_spk("beneficiary")
    _, recovery = node.new_spk("recovery")
    txid = node.call("sendtoaddress", address, 0.001)
    block = node.call("generatetoaddress", 1, node.miner_addr)[0]
    funded = node.call("getrawtransaction", txid, True, block)
    [index] = [o["n"] for o in funded["vout"] if o["scriptPubKey"]["hex"] == funding.hex()]
    live = node.call("gettxout", txid, index)
    assert round(live["value"] * 1e8) == 100000 and live["scriptPubKey"]["hex"] == funding.hex()
    policy = replace(initial.policy, funded_outpoint=(txid, index),
                     funded_script_pubkey_hex=funding.hex(),
                     honest_beneficiary_spk_hex=beneficiary.hex(),
                     recovery_beneficiary_spk_hex=recovery.hex())
    raw = node.call("createrawtransaction", [dict(txid=txid, vout=index, sequence=6)],
                    [{dest: 0.000975}])
    signed = node.call("signrawtransactionwithwallet", raw)
    assert signed["complete"]
    wire = signed["hex"]
    decoded = node.call("decoderawtransaction", wire)
    [vin], [vout] = decoded["vin"], decoded["vout"]
    assert decoded["version"] >= 2 and decoded["locktime"] == 0
    assert (vin["txid"], vin["vout"]) == policy.funded_outpoint and vin["sequence"] == 6
    amount = round(vout["value"] * 1e8)
    assert amount == 97500 and vout["scriptPubKey"]["hex"] == beneficiary.hex()
    tx = replace(initial.tx, inputs=(policy.funded_outpoint,), outputs=((amount,beneficiary.hex()),),
                 committed_script_sha256=sha256(funding).hexdigest(), policy_digest=policy.digest(),
                 tx_bytes_sha256=sha256(bytes.fromhex(wire)).hexdigest())
    good = replace(initial, policy=policy, tx=tx, statement=replace(
        initial.statement, policy_digest=policy.digest())).reanchor()
    good.oracle()
    bad = replace(good, tx=replace(tx, outputs=((amount, recovery.hex()),))).reanchor()
    assert not evaluate_terminal_settlement(policy, bad.tx, is_honest_claim=True,
                                            confirmed=False).policy_conformed
    assert prove(bad, bad) == "rejected" and prove(good, bad) == "rejected"
    assert prove(good, good) == "accepted"
    premature = node.relay(wire)
    assert not premature["allowed"] and "non-BIP68-final" in premature["reject-reason"]
    node.call("generatetoaddress", 5, node.miner_addr)
    assert node.relay(wire)["allowed"]
    mined, tip, _ = node.mine_tx(wire)
    assert mined and not node.relay(wire)["allowed"]
    confirmed = node.call("getrawtransaction", decoded["txid"], False, tip)
    assert sha256(bytes.fromhex(confirmed)).hexdigest() == tx.tx_bytes_sha256
    result = evaluate_terminal_settlement(policy, tx, is_honest_claim=True, confirmed=True)
    assert result.policy_conformed and result.legitimate_completion and result.fee_sats == 2500
    restart(node)
    assert node.call("getbestblockhash") == tip and node.call("gettxout",txid,index) is None
    node.call("invalidateblock", tip)
    assert node.call("gettxout",txid,index,False) is not None
    node.call("reconsiderblock", tip)
    assert node.call("getbestblockhash") == tip and node.call("gettxout",txid,index) is None
    node.check_isolation_still_holds()
    return dict(core_sha256=node.binary_sha256, network="isolated-regtest", sats=amount,
                fee=result.fee_sats, vbytes=decoded["vsize"], sequence=vin["sequence"],
                proof_accept=1, proof_reject=2, premature_rejected=True, mature_confirmed=True,
                duplicate_rejected=True, restart=True, invalidate_reconsider=True,
                settlement_authorized=False, funded_reject_lock=False)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    node = IsolatedRegtestNode(expected_binary_sha256=CORE)
    try:
        print(json.dumps(run(node), sort_keys=True))
    finally:
        node.stop()
