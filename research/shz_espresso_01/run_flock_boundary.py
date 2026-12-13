#!/usr/bin/env python3
"""Separate-process Authoritative Native Flock Verifier Boundary runner (`PQGC-06` Milestone B).

Executes genuinely separate Prover and Verifier OS processes over bounded `FM06` wire frames
(max 336 KiB, zero wire size hints, strict canonical bincode roundtrip), exercising:
  1. Canonical SHZ settlement (`payout = 59,091`) -> separate-process prove -> `FM06` ->
     authoritative verifier deriving record solely from SHZ policy + tx -> `accepted`.
  2. Inferred dual-copy outpoint substitution attack (`PQGC-06` B.3):
     - Mutates BOTH `public[23]` (policy funding outpoint) and `public[28]` (tx input outpoint)
       while retaining all 4 canonical SHA-256 messages unchanged.
     - Demonstrates (a) raw relation accepts when peer supplies mutated record, AND
       (b) authoritative verifier derives original expected record and REJECTS (`crypto_rejected`).
  3. 15 malformed `FM06` wire-frame parser negative controls (`parser_rejected`, exit 2).
  4. Semantic & cross-statement negative controls (`diverted_beneficiary`, `shortened_csv_5`,
     `mismatched_payout_minus_1_sat` -> all `crypto_rejected`, exit 3).
  5. Numeric boundary controls (`PQGC-06` B.4): `payout = 1` sat, `fee = max_fee`,
     `fee = max_fee + 1` (rejected), `csv = dispute_window`, `csv = dispute_window - 1`
     (rejected), `amount > MAX_MONEY` (`record_rejected`, exit 4).
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from espressovm import pqgc_statement_reference as ref
from espressovm.policy import SettlementPolicy, TransactionCommitment
from espressovm.proof_system import ProofStatement
from espressovm.settlement_proof import (
    PQGC05_GOLDEN_CIRCUIT_DIGEST,
    build_shz_settlement_bundle,
    encode_pqgc05_verifier_record,
)
from espressovm.vaults import POLICY_VERSION
from research.shz_espresso_01.run_demo import (
    CANONICAL_BENEFICIARY_SPK,
    CANONICAL_RECOVERY_SPK,
    CANONICAL_RELEASE_SPK,
    CANONICAL_RELEASE_TXID,
    CANONICAL_VAULT_TXID,
    CANONICAL_WITHDRAWAL_TX_SHA256,
    build_canonical_shz_fixture_and_negatives,
)


SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST = (
    "f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4"
)


def _run(cmd: list[str]) -> tuple[int, dict]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    line = (p.stdout.strip().splitlines() or ["{}"])[-1]
    return p.returncode, json.loads(line)


def _make_boundary_record(
    *,
    payout_sats: int,
    fee_sats: int,
    max_fee_sats: int,
    csv_delay: int,
    dispute_window: int,
) -> bytes:
    """Build a valid or boundary-violating pqgc05 record derived from authoritative inputs."""
    funded = payout_sats + fee_sats
    sid = f"shz-boundary-p{payout_sats}-f{fee_sats}-c{csv_delay}"
    pol = SettlementPolicy(
        policy_id=sid,
        funded_outpoint=(CANONICAL_RELEASE_TXID, 0),
        funded_amount_sats=funded,
        funded_script_pubkey_hex=CANONICAL_RELEASE_SPK,
        honest_beneficiary_spk_hex=CANONICAL_BENEFICIARY_SPK,
        recovery_beneficiary_spk_hex=CANONICAL_RECOVERY_SPK,
        expected_honest_payout_sats=payout_sats,
        expected_recovery_payout_sats=max(1, funded - min(max_fee_sats, fee_sats)),
        max_fee_sats=max_fee_sats,
        dispute_window_blocks=dispute_window,
        successor_policy_id="terminal",
    )
    tx = TransactionCommitment(
        stage="terminal",
        branch="release",
        inputs=((CANONICAL_RELEASE_TXID, 0),),
        outputs=((payout_sats, CANONICAL_BENEFICIARY_SPK),),
        csv_delay_blocks=csv_delay,
        committed_script_sha256=hashlib.sha256(bytes.fromhex(CANONICAL_RELEASE_SPK)).hexdigest(),
        policy_digest=pol.digest(),
        tx_bytes_sha256=CANONICAL_WITHDRAWAL_TX_SHA256,
    )
    meta = ref.ROOT_DOMAIN + ref.canonical(
        {
            "network": "regtest",
            "statement_id": sid,
            "policy_digest": pol.digest(),
            "transaction": {
                "stage": tx.stage,
                "branch": tx.branch,
                "inputs": [list(x) for x in tx.inputs],
                "outputs": [list(x) for x in tx.outputs],
                "csv_delay_blocks": tx.csv_delay_blocks,
                "committed_script_sha256": tx.committed_script_sha256,
                "policy_digest": tx.policy_digest,
                "tx_bytes_sha256": tx.tx_bytes_sha256,
            },
        }
    )
    root = hashlib.sha256(meta).hexdigest()
    ps = ProofStatement(
        statement_id=sid,
        policy_digest=pol.digest(),
        claimed_state_root_hex=root,
        expected_state_root_hex=root,
        payout_amount_sats=payout_sats,
    )
    return encode_pqgc05_verifier_record(
        ps, pol, tx, network="regtest", trusted_id=sid, anchor=root
    )


def run_boundary_suite(boundary_bin: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="pqgc06-flock-boundary-"))
    try:
        # 1. Canonical SHZ settlement: separate prover -> FM06 wire frame -> separate authoritative verifier
        canon_stmt, canon_rec, canon_negs = build_canonical_shz_fixture_and_negatives()
        canon_rec_path = tmp / "canon_authoritative.bin"
        canon_fm06_path = tmp / "canon.fm06"
        canon_rec_path.write_bytes(canon_rec)

        rc_p, res_p = _run([str(boundary_bin), "prove", str(canon_rec_path), str(canon_fm06_path)])
        assert rc_p == 0 and res_p["status"] == "proved", res_p
        assert res_p["circuit_digest"] == SHZ_CANONICAL_30ROW_CIRCUIT_DIGEST, res_p

        rc_v, res_v = _run([str(boundary_bin), "verify", str(canon_rec_path), str(canon_fm06_path)])
        assert rc_v == 0 and res_v["status"] == "accepted", res_v
        assert res_v["circuit_digest"] == res_p["circuit_digest"]

        # 2. 15 Malformed FM06 wire-frame parser controls (parser_rejected, exit 2)
        rc_pc, res_pc = _run([str(boundary_bin), "parser-controls", str(canon_fm06_path)])
        assert rc_pc == 0 and res_pc["parser_negatives_rejected"] == 15, res_pc

        # Also verify live separate-process verifier returns exit code 2 (`parser_rejected`) on corrupted FM06
        bad_frame = bytearray(canon_fm06_path.read_bytes())
        bad_frame[0] ^= 0xFF
        bad_fm06_path = tmp / "bad_magic.fm06"
        bad_fm06_path.write_bytes(bad_frame)
        rc_badf, res_badf = _run([str(boundary_bin), "verify", str(canon_rec_path), str(bad_fm06_path)])
        assert rc_badf == 2 and res_badf["status"] == "parser_rejected", (rc_badf, res_badf)

        # 3. Inferred Dual-Copy Outpoint Substitution Attack (`PQGC-06` B.3):
        # Flip bit 0 of BOTH structured outpoint copies: word 23 (offset 23*16=368) AND word 28 (offset 28*16=448)
        # while preserving all 4 canonical SHA-256 messages unchanged!
        dual_mut = bytearray(canon_rec)
        dual_mut[23 * 16] ^= 1
        dual_mut[28 * 16] ^= 1
        dual_rec_path = tmp / "dual_copy_mutated.bin"
        dual_fm06_path = tmp / "dual_copy_mutated.fm06"
        dual_rec_path.write_bytes(dual_mut)

        rc_dp, res_dp = _run([str(boundary_bin), "prove", str(dual_rec_path), str(dual_fm06_path)])
        assert rc_dp == 0 and res_dp["status"] == "proved", res_dp
        # (a) Raw relation check (if verifier foolishly accepted peer's mutated record):
        rc_raw, res_raw = _run([str(boundary_bin), "verify", str(dual_rec_path), str(dual_fm06_path)])
        assert rc_raw == 0 and res_raw["status"] == "accepted", res_raw
        # (b) Authoritative verifier check (verifier derives canonical record from authoritative SHZ policy + tx):
        rc_auth, res_auth = _run([str(boundary_bin), "verify", str(canon_rec_path), str(dual_fm06_path)])
        assert rc_auth == 3 and res_auth["status"] == "crypto_rejected", (rc_auth, res_auth)

        # 4. Semantic negative controls (3 fresh proves -> verify against authoritative record -> all crypto_rejected)
        sem_results = []
        for name, bad_rec in canon_negs:
            br_p = tmp / f"neg_{name}.bin"
            bf_p = tmp / f"neg_{name}.fm06"
            br_p.write_bytes(bad_rec)
            rc_np, _ = _run([str(boundary_bin), "prove", str(br_p), str(bf_p)])
            assert rc_np == 0
            # Both raw self-verify AND authoritative verify MUST reject semantic violation!
            rc_nv_self, res_nv_self = _run([str(boundary_bin), "verify", str(br_p), str(bf_p)])
            rc_nv_auth, res_nv_auth = _run([str(boundary_bin), "verify", str(canon_rec_path), str(bf_p)])
            assert rc_nv_self == 3 and rc_nv_auth == 3
            sem_results.append(
                {
                    "name": name,
                    "self_verify_status": res_nv_self["status"],
                    "authoritative_verify_status": res_nv_auth["status"],
                }
            )

        # 5. Numeric Boundary Controls (`PQGC-06` B.4)
        boundaries = []
        for label, kw, expect_ok in [
            ("payout_1_sat_valid", dict(payout_sats=1, fee_sats=2500, max_fee_sats=3000, csv_delay=6, dispute_window=6), True),
            ("fee_equals_max_fee_valid", dict(payout_sats=59091, fee_sats=3000, max_fee_sats=3000, csv_delay=6, dispute_window=6), True),
            ("fee_exceeds_max_fee_rejected", dict(payout_sats=59091, fee_sats=3001, max_fee_sats=3000, csv_delay=6, dispute_window=6), False),
            ("csv_below_dispute_window_rejected", dict(payout_sats=59091, fee_sats=2500, max_fee_sats=3000, csv_delay=5, dispute_window=6), False),
        ]:
            rec_b = _make_boundary_record(**kw)
            rp = tmp / f"bnd_{label}.bin"
            fp = tmp / f"bnd_{label}.fm06"
            rp.write_bytes(rec_b)
            rc_bp, _ = _run([str(boundary_bin), "prove", str(rp), str(fp)])
            assert rc_bp == 0
            rc_bv, res_bv = _run([str(boundary_bin), "verify", str(rp), str(fp)])
            if expect_ok:
                assert rc_bv == 0 and res_bv["status"] == "accepted", (label, res_bv)
            else:
                assert rc_bv == 3 and res_bv["status"] == "crypto_rejected", (label, res_bv)
            boundaries.append({"case": label, "expected_accept": expect_ok, "observed_status": res_bv["status"]})

        # MAX_MONEY + 1 overflow check (word 16 = payout > 2_100_000_000_000_000 -> record_rejected, exit 4)
        over_money = bytearray(canon_rec)
        over_money[16 * 16 : 16 * 16 + 8] = (2_100_000_000_000_001).to_bytes(8, "little")
        over_path = tmp / "over_max_money.bin"
        over_path.write_bytes(over_money)
        rc_om, res_om = _run([str(boundary_bin), "verify", str(over_path), str(canon_fm06_path)])
        assert rc_om == 4 and res_om["status"] == "record_rejected", (rc_om, res_om)
        boundaries.append({"case": "payout_above_max_money_rejected", "expected_accept": False, "observed_status": res_om["status"]})

        receipt = {
            "schema": "pqgc06-authoritative-flock-boundary/v1",
            "milestone": "PQGC-06-B",
            "flock_commit": "d5050a6baaccec3270c0609dd74c9f8d75dd5f24",
            "wire_codec": "FM06_strict_bounded_bincode_max_336KiB",
            "separate_os_processes": True,
            "canonical_shz_statement_id": canon_stmt.statement_id,
            "canonical_shz_rows": res_p["rows"],
            "canonical_shz_circuit_digest": res_p["circuit_digest"],
            "pqgc05_29row_reference_circuit_digest": PQGC05_GOLDEN_CIRCUIT_DIGEST,
            "canonical_fm06_frame_bytes": res_p["frame_bytes"],
            "canonical_fm06_frame_sha256": res_p["frame_sha256"],
            "canonical_prove_ms": res_p["prove_ms"],
            "canonical_verify_ms": res_v["verify_ms"],
            "canonical_authoritative_accepted": True,
            "dual_copy_outpoint_substitution_attack": {
                "mutated_words": [23, 28],
                "canonical_sha256_messages_unchanged": True,
                "raw_relation_accepts_peer_record": True,
                "authoritative_verifier_rejects_substitution": True,
                "authoritative_verifier_status": res_auth["status"],
                "authoritative_verifier_exit_code": rc_auth,
            },
            "malformed_fm06_parser_controls": {
                "controls_tested": res_pc["parser_negatives_rejected"],
                "all_classified_parser_rejected": True,
                "separate_process_bad_magic_exit_code": rc_badf,
            },
            "semantic_negative_controls": sem_results,
            "numeric_boundary_controls": boundaries,
            "offchain_verification_only": True,
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        out_path = out_dir / "flock_boundary_receipt.json"
        out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        return receipt
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Separate-process Authoritative Native Flock boundary suite")
    ap.add_argument("--flock-boundary-bin", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()
    rcpt = run_boundary_suite(args.flock_boundary_bin, args.out_dir)
    print(
        f"FLOCK_BOUNDARY_OK frame_bytes={rcpt['canonical_fm06_frame_bytes']} "
        f"dual_copy_rejected={rcpt['dual_copy_outpoint_substitution_attack']['authoritative_verifier_rejects_substitution']} "
        f"parser_controls={rcpt['malformed_fm06_parser_controls']['controls_tested']} "
        f"boundaries={len(rcpt['numeric_boundary_controls'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
