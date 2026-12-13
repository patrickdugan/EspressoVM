"""Unit tests for TL-ESPRESSO-01 Phase 2 miner-direct Signet, liveness model, and scrubbed receipts."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from espressovm import RECEIPTS_DIR
from espressovm.miner_direct_signet import (
    BIP325_SIGNET_GENESIS_HASH,
    MAX_CONSENSUS_P2WSH_ITEM_BYTES,
    MAX_CONSENSUS_P2WSH_SCRIPT_BYTES,
    MAX_CONSENSUS_P2WSH_WITNESS_ITEMS,
    PQGC05_EXPECTED_COMMITMENT_BYTES,
    PQGC05_EXPECTED_PROOF_BYTES,
    PQGC05_PINNED_CIRCUIT_DIGEST,
    compute_merkle_branch,
    compute_merkle_root,
    compute_miner_direct_liveness_model,
    dsha256,
    evaluate_miner_direct_frontier,
    script_num_bip34,
)

FORBIDDEN_RECEIPT_TOKENS = (
    "private_key",
    "privkey",
    "secret_key",
    "commitment_opening",
    "tl-signet-read-token",
    "tl-signet-oper-token",
    "C:\\Users\\",
    "/mnt/c/Users/",
    "C:/Users/",
    "raw_tx_hex",
    "signed_hex",
)


class MinerDirectSignetUnitTests(unittest.TestCase):
    def test_consensus_frontier_exact_bounds_and_m1_opt_speedup(self) -> None:
        frontier = evaluate_miner_direct_frontier()
        self.assertEqual(frontier["schema"], "tl-espresso-miner-direct-frontier/v1")
        self.assertEqual(frontier["stock_consensus_miner_direct_limits"]["max_witness_script_bytes"], MAX_CONSENSUS_P2WSH_SCRIPT_BYTES)
        self.assertEqual(frontier["stock_consensus_miner_direct_limits"]["max_witness_stack_items"], MAX_CONSENSUS_P2WSH_WITNESS_ITEMS)
        self.assertEqual(frontier["stock_consensus_miner_direct_limits"]["max_witness_item_bytes"], MAX_CONSENSUS_P2WSH_ITEM_BYTES)
        self.assertFalse(frontier["stock_consensus_miner_direct_limits"]["soft_fork_required"])

        by_id = {c["construction_id"]: c for c in frontier["candidates"]}
        m1 = by_id["m1_dual_pool_reserve_224_n74_inline_2of3"]
        self.assertEqual(m1["script_bytes"], 3679)
        self.assertEqual(m1["counted_ops"], 200)
        self.assertFalse(m1["fits_standard_relay"])
        self.assertTrue(m1["fits_consensus_miner_direct"])
        self.assertTrue(m1["inline_guardian_enforced_by_consensus"])

        m1_opt = by_id["m1_opt_dual_pool_n90_inline_2of3_pq_csv"]
        self.assertEqual(m1_opt["script_bytes"], 4223)
        self.assertEqual(m1_opt["counted_ops"], 201)
        self.assertFalse(m1_opt["fits_standard_relay"])
        self.assertTrue(m1_opt["fits_consensus_miner_direct"])
        self.assertTrue(m1_opt["inline_guardian_enforced_by_consensus"])
        self.assertTrue(m1_opt["disjoint_pq_csv_recovery"])
        # n=90 cuts reduced-pool signing work ratio dramatically vs n=74
        self.assertLess(m1_opt["signer_work_penalty_vs_n113"], 7.0)
        self.assertGreater(m1["signer_work_penalty_vs_n113"], 30.0)

        m2 = by_id["m2_3branch_n78_bitvm3_disprove_inline_2of3_pq_csv"]
        self.assertEqual(m2["script_bytes"], 3784)
        self.assertEqual(m2["counted_ops"], 201)
        self.assertTrue(m2["inline_bitvm3_disprove_slash"])
        self.assertTrue(m2["fits_consensus_miner_direct"])

        ceil = by_id["ceiling_inline_10of15_quorum_plus_pqsb"]
        self.assertFalse(ceil["fits_consensus_miner_direct"])
        self.assertGreater(ceil["counted_ops"], 201)

        self.assertFalse(frontier["qualification_flags"]["production_qualified"])
        self.assertFalse(frontier["qualification_flags"]["post_quantum_certified"])

    def test_liveness_model_monotonicity_and_failover_safety(self) -> None:
        model = compute_miner_direct_liveness_model()
        self.assertEqual(model["schema"], "tl-espresso-miner-direct-liveness-model/v1")
        coal = model["reference_coalition"]
        self.assertAlmostEqual(coal["alpha_nominal"], 0.10)
        self.assertAlmostEqual(coal["alpha_single_miner_failover_worst_case"], 0.05)
        self.assertGreaterEqual(coal["recommended_min_csv_dispute_window_blocks"], 576)
        self.assertLess(coal["missed_inclusion_prob_at_recommended_csv_failover"], 1e-10)

        rows = model["hashrate_sensitivity_table"]
        for r in rows:
            probs = r["missed_inclusion_prob_by_csv_window"]
            self.assertGreaterEqual(probs["csv_6"], probs["csv_144"])
            self.assertGreaterEqual(probs["csv_144"], probs["csv_288"])
            self.assertGreaterEqual(probs["csv_288"], probs["csv_576"])
            self.assertGreaterEqual(probs["csv_576"], probs["csv_1008"])
            self.assertGreaterEqual(probs["csv_1008"], probs["csv_2016"])

    def test_merkle_branch_roundtrip_and_bip34_height_encoding(self) -> None:
        txids_be = [dsha256(f"tx-{i}".encode("utf-8"))[::-1].hex() for i in range(5)]
        root_le = compute_merkle_root([bytes.fromhex(t)[::-1] for t in txids_be])
        for idx in range(len(txids_be)):
            branch = compute_merkle_branch(txids_be, idx)
            cur = bytes.fromhex(txids_be[idx])[::-1]
            pos = idx
            for sib_hex in branch:
                sib = bytes.fromhex(sib_hex)[::-1]
                cur = dsha256(cur + sib) if (pos & 1) == 0 else dsha256(sib + cur)
                pos >>= 1
            self.assertEqual(cur, root_le)

        self.assertEqual(script_num_bip34(0), b"\x00")
        self.assertEqual(script_num_bip34(1), b"\x51")
        self.assertEqual(script_num_bip34(16), b"\x60")
        self.assertEqual(script_num_bip34(17), b"\x01\x11")
        self.assertEqual(script_num_bip34(128), b"\x02\x80\x00")

    def test_exported_signet_miner_direct_receipts_scrubbed_and_consistent(self) -> None:
        demo_path = RECEIPTS_DIR / "tl_espresso_signet_miner_direct_demo.json"
        liveness_path = RECEIPTS_DIR / "tl_espresso_miner_direct_liveness_model.json"
        flock_path = RECEIPTS_DIR / "tl_espresso_native_flock_proof_receipt.json"
        if not demo_path.is_file():
            self.skipTest("Signet demo receipt not yet generated")

        for p in (demo_path, liveness_path, flock_path):
            raw = p.read_text(encoding="utf-8")
            for forbidden in FORBIDDEN_RECEIPT_TOKENS:
                self.assertNotIn(forbidden, raw, f"Forbidden token {forbidden!r} leaked into {p.name}")

        demo = json.loads(demo_path.read_text(encoding="utf-8"))
        self.assertEqual(demo["chain"], "signet")
        self.assertEqual(demo["genesis_hash"], BIP325_SIGNET_GENESIS_HASH)
        self.assertEqual(demo["public_signet_gate_preserved"]["coauth_error_code"], "SIGNET_BROADCAST_BLOCKED")
        self.assertFalse(demo["qualification"]["production_qualified"])
        self.assertFalse(demo["qualification"]["post_quantum_certified"])
        self.assertFalse(demo["qualification"]["public_signet_broadcast_approved"])

        lc = demo["tradelayer_signet_lifecycle"]
        self.assertEqual(lc["policy_profile"], "utxoref-espresso-inline-m1-v1")
        self.assertEqual(len(lc["deposit_merkle_header_audits"]), 3)
        self.assertTrue(all(a["merkle_inclusion_verified"] for a in lc["deposit_merkle_header_audits"]))
        self.assertEqual(lc["epoch_1"]["native_flock_verdict"], "accepted")
        self.assertEqual(lc["epoch_1"]["native_flock_tampered_verdict"], "rejected")
        self.assertEqual(lc["epoch_2_with_reorg_and_miner_failover"]["native_flock_verdict"], "accepted")
        self.assertEqual(lc["epoch_2_with_reorg_and_miner_failover"]["cross_epoch_flock_substitution_verdict"], "rejected")
        self.assertTrue(lc["epoch_2_with_reorg_and_miner_failover"]["sticky_pqsb_blocked_conflicting_rbf"])
        self.assertEqual(lc["epoch_2_with_reorg_and_miner_failover"]["live_signet_public_node_utxo_sats"], 445_000)
        self.assertTrue(lc["final_reconciliation"]["exact_conservation"])
        self.assertTrue(lc["final_tradelayer_ledger_replay_audit"]["ledger_conservation_ok"])
        self.assertTrue(lc["final_tradelayer_ledger_replay_audit"]["account_bisimulation_ok"])

        flock = json.loads(flock_path.read_text(encoding="utf-8"))
        self.assertEqual(flock["pinned_circuit_digest"], PQGC05_PINNED_CIRCUIT_DIGEST)
        self.assertEqual(flock["proof_bytes_bincode"], PQGC05_EXPECTED_PROOF_BYTES)
        self.assertEqual(flock["commitment_bytes_bincode"], PQGC05_EXPECTED_COMMITMENT_BYTES)
        self.assertEqual(flock["cross_epoch_substitution_verdict"], "rejected")


if __name__ == "__main__":
    unittest.main()
