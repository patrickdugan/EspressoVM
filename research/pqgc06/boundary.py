"""STAGING_ONLY. Only proof envelope bytes may come from the peer."""
from hashlib import sha256
from pathlib import Path
from dataclasses import replace
import json
import resource
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/"src"), str(ROOT/"research/pqgc05")]
from vectors import Records, fixture, negatives, ref, ProofStatement, SettlementPolicy, TransactionCommitment

MAX = 8+336*1024
times = dict(prove=0., verify=0., trace=0.)


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (5 << 30, 5 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _pipe(binary, op, record, peer=b""):
    start = time.monotonic()
    data = len(record).to_bytes(4, "little")+record+peer
    p = subprocess.run([binary, op], input=data, capture_output=True, timeout=90,
                       preexec_fn=limits)
    times[op] += time.monotonic()-start
    if p.returncode:
        for line in p.stderr.decode(errors="replace").splitlines():
            if line.startswith(("PQGC06 trace ", "PQGC06 replay ", "PQGC06 boolean ")):
                print(line, flush=True)
        import re
        location = re.findall(rb"[A-Za-z0-9_/.-]+\.rs:[0-9]+:[0-9]+", p.stderr)
        raise RuntimeError(f"{op} worker failed closed ({p.returncode}) at {location[:1]}")
    if op == "prove":
        if sys.argv[2:] == ["capture"] or len(record) >= 8191 or record == fixture().encode():
            for line in p.stderr.decode().splitlines():
                if line.startswith("PQGC06 geometry "):
                    print(line)
        if not p.stdout.startswith(b"PG06") or len(p.stdout) > MAX:
            raise ValueError("prover record or size")
        return p.stdout
    if op == "trace":
        for line in p.stderr.decode().splitlines():
            if line.startswith(("PQGC06 trace ", "PQGC06 fork ", "PQGC06 merge ",
                                "PQGC06 replay ", "PQGC06 boolean ", "PQGC06 matrix ")):
                print(line, flush=True)
    return p.stdout.strip().decode()


def verify(binary, *, policy: SettlementPolicy, expected: ProofStatement,
           anchor: str, authenticated_tx: TransactionCommitment, network: str,
           trusted_id: str, peer: bytes, trace=False):
    """The embedding application owns all named arguments except peer."""
    if type(peer) is not bytes or len(peer) > MAX:
        return "parser"
    if (type(expected) is not ProofStatement or type(policy) is not SettlementPolicy or
            type(authenticated_tx) is not TransactionCommitment):
        return "record"
    try:
        raw = Records(expected, policy, authenticated_tx, network, trusted_id, anchor).encode()
    except (ValueError, TypeError, ref.ContractError):
        return "record"
    return _pipe(binary, "trace" if trace else "verify", raw, peer)


def check(binary, r, peer, trace=False):
    return verify(binary, policy=r.policy, expected=r.statement, anchor=r.anchor,
                  authenticated_tx=r.tx, network=r.network, trusted_id=r.trusted_id,
                  peer=peer, trace=trace)


def numeric(pay, funded, cap, delay=6):
    r = fixture()
    p = replace(r.policy, funded_amount_sats=funded, expected_honest_payout_sats=pay,
                expected_recovery_payout_sats=funded-1, max_fee_sats=cap)
    tx = replace(r.tx, outputs=((pay, r.tx.outputs[0][1]),), policy_digest=p.digest(),
                 csv_delay_blocks=delay)
    s = replace(r.statement, payout_amount_sats=pay, policy_digest=p.digest())
    return replace(r, policy=p, tx=tx, statement=s).reanchor()


def extra():
    m = ref.MAX_MONEY
    for name, values in [
        ("one", (1, 2, 1)), ("equal", (2, 2, 1)), ("fee_at", (10, 13, 3)),
        ("fee_over", (10, 14, 3)), ("at_window", (10, 11, 1, 6)),
        ("below_window", (10, 11, 1, 5)), ("max", (m-1, m, 1)),
        ("near_max", (m-2, m-1, 1))]:
        yield name, numeric(*values)
    for length in [55, 56, 63, 64]:
        name = "p"*(length-len(ref.ID_DOMAIN))
        r = fixture()
        yield f"id{length}", replace(r, trusted_id=name,
                                      statement=replace(r.statement, statement_id=name)).reanchor()


def scale(n):
    r = fixture()
    p = replace(r.policy, funded_script_pubkey_hex="ab"*n)
    return replace(r, policy=p, tx=replace(r.tx, policy_digest=p.digest()),
                   statement=replace(r.statement, policy_digest=p.digest())).reanchor()


def malformed(proof):
    def patch(i, b):
        return proof[:i]+b+proof[i+len(b):]
    yield "magic", patch(0, b"XXXX")
    yield "length", patch(4, b"\xff"*4)
    yield "truncated", proof[:-1]
    yield "trailing", proof+b"\0"
    yield "inner_trailing", patch(4, (len(proof)-7).to_bytes(4,"little"))+b"\0"
    yield "over", bytes(MAX+1)
    yield "cap", patch(8, b"\xff"*8)
    # 128 cap hashes, PCS params, Boolean Option, then round1_ab and round1_c.
    flag = 8+4145
    assert proof[flag] == 1
    yield "option", patch(flag, b"\2")
    first = flag+1
    n = int.from_bytes(proof[first:first+8], "little")
    assert 1 <= n <= 16384
    yield "ab", patch(first, b"\xff"*8)
    yield "c", patch(first+8+16*n, b"\xff"*8)
    yield "count", patch(first, (16385).to_bytes(8,"little"))
    # Correctly reframe a vector with one missing field. The outer frame
    # and bincode remain self-consistent, but the fixed RS schema must fail.
    assert n == 64
    short = patch(first, (n-1).to_bytes(8, "little"))
    short = short[:first+8]+short[first+24:]
    yield "short_rs", short[:4]+(len(short)-8).to_bytes(4,"little")+short[8:]
    # A binary field has all 2^128 canonical words, including all ones.
    # Removing a byte instead does not encode a field element.
    partial = proof[:first+8+15]
    yield "partial_word", partial[:4]+(len(partial)-8).to_bytes(4,"little")+partial[8:]


def run(binary):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    baseline = json.loads((ROOT/"research/pqgc05/receipts/oracle.json").read_bytes())
    valid = [fixture(i) for i in range(4)]
    proofs, results = [], {}
    cases = [(f"valid{i}", r) for i, r in enumerate(valid)]+list(negatives(valid[0]))
    assert set(baseline) == set(dict(cases)) and len(cases) == 23
    for name, r in cases+list(extra()):
        raw = r.encode()
        try:
            oracle = r.oracle().reference_relation_satisfied
        except ref.ContractError:
            oracle = False
        if name in baseline:
            assert sha256(raw).hexdigest() == baseline[name]["verifier_input_sha256"]
            assert oracle == baseline[name]["reference"]
        proof = _pipe(binary, "prove", raw)
        kind = check(binary, r, proof)
        results[name] = [kind, len(proof)]
        assert kind == ("accept" if oracle else "crypto"), (name, kind, oracle)
        if name.startswith("valid"):
            proofs.append(proof)
    print("PQGC06 cases", json.dumps(results, sort_keys=True), flush=True)
    for i, p in enumerate(proofs):
        for j, r in enumerate(valid):
            if i != j:
                assert check(binary, r, p) == "crypto"
    r, p = valid[0], proofs[0]
    bad = []
    for name, b in malformed(p):
        assert check(binary, r, b) == "parser", name
        bad.append(name)
    assert check(binary, r, p[:16]+bytes([p[16]^1])+p[17:]) == "crypto"
    first_word = 8+4145+1+8
    assert check(binary, r, p[:first_word]+b"\xff"*16+p[first_word+16:]) == "crypto"
    raw = bytearray(r.encode())
    for i in (23,28):
        raw[16*i] ^= 1
    changed = _pipe(binary, "prove", raw)
    assert _pipe(binary, "verify", raw, changed) == "accept"
    assert check(binary, r, changed) == "crypto"
    assert check(binary, r, raw+changed) == "parser"
    print(f"PQGC06 transfer substitutions=12 raw_double=accept typed_double=crypto malformed={len(bad)}", flush=True)
    assert check(binary, r, p, trace=True) == "accept"
    n = 34+(8192-len(r.encode()))//2
    big = scale(n)
    assert len(big.encode()) in (8191,8192)
    big.oracle()
    try:
        large = _pipe(binary,"prove",big.encode())
        large_result = check(binary, big, large)
        print("PQGC06 large_frame", len(large), flush=True)
    except RuntimeError as failure:
        print("PQGC06 profile", str(failure), flush=True)
        large_result = "worker_fault"
    print("PQGC06 large", len(big.encode()), large_result, flush=True)
    assert check(binary, scale(n+1), p) == "record"
    assert check(binary, numeric(ref.MAX_MONEY,ref.MAX_MONEY+1,1), p) == "record"
    print("PQGC06 B", json.dumps(dict(fresh=35, substitutions=12, malformed=bad,
        altered_cap="crypto", all_ones_word="crypto", raw_double="accept", typed_double="crypto", replacement="parser",
        max_record=len(big.encode()), large_result=large_result, oversized="record", above_money="record",
        seconds=times, settlement_authorized=False)), flush=True)
    assert large_result == "accept"


if __name__ == "__main__":
    if sys.argv[2:] == ["capture"]:
        binary, r = sys.argv[1], fixture()
        n = 34+(8192-len(r.encode()))//2
        for size in (n, 2100, 700):
            big = scale(size)
            try:
                result = check(binary,big,_pipe(binary,"prove",big.encode()))
            except RuntimeError as failure:
                result = str(failure)
            print("PQGC06 profile", size, len(big.encode()), result)
        assert check(binary,r,_pipe(binary,"prove",r.encode()),trace=True) == "accept"
    else:
        run(sys.argv[1])
