"""Unit tests for TL-ESPRESSO-01 TradeLayer Espresso Vaults interface, Signet config, and receipt invariants."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from espressovm import RECEIPTS_DIR
from espressovm.pqsb_interface import build_custody_profile_catalog
from espressovm.tradelayer_vaults import SIGNET_GENESIS_HASH, build_signet_readonly_config


class TradeLayerVaultsTests(unittest.TestCase):
    def test_signet_readonly_config_matches_shz_espresso_v1_policy(self) -> None:
        cfg = build_signet_readonly_config()
        self.assertEqual(cfg.schema, "espresso-vaults-signet-readonly-config/v1")
        self.assertEqual(cfg.network, "signet")
        self.assertEqual(cfg.genesis_hash, SIGNET_GENESIS_HASH)
        self.assertTrue(cfg.read_only)
        self.assertFalse(cfg.broadcast_allowed)
        self.assertTrue(cfg.wallet_disabled)
        self.assertEqual(cfg.scope_gate_status, "READ_ONLY_PENDING_ESPRESSOVM_SCOPE_REVISION")
        self.assertFalse(cfg.risc0_testnet4_usable_for_signet)
        self.assertEqual(cfg.security_qualification, "UNVERIFIED")
        self.assertFalse(cfg.release_qualified)
        rendered = cfg.render_conf()
        self.assertIn("signet=1", rendered)
        self.assertIn("disablewallet=1", rendered)
        self.assertIn("acceptnonstdtxn=0", rendered)

    def test_custody_profile_catalog_includes_utxoref_profiles_and_honest_flags(self) -> None:
        catalog = build_custody_profile_catalog()
        self.assertIn("utxoref_taproot_v2", catalog)
        self.assertIn("utxoref_espresso_pqsb_v1", catalog)
        esp = catalog["utxoref_espresso_pqsb_v1"]
        self.assertEqual(esp.security_qualification, "UNVERIFIED")
        self.assertTrue(esp.fits_standard_relay)
        self.assertTrue(esp.one_time_pool_required)
        self.assertFalse(esp.compatible_with_taproot_musig2)

    def test_regtest_demo_and_signet_receipts_scrubbed_and_unverified(self) -> None:
        demo_path = RECEIPTS_DIR / "tl_espresso_regtest_demo.json"
        sig_path = RECEIPTS_DIR / "tl_espresso_signet_readonly_config.json"
        self.assertTrue(demo_path.is_file(), f"missing {demo_path}")
        self.assertTrue(sig_path.is_file(), f"missing {sig_path}")

        raw_demo = demo_path.read_text(encoding="utf-8")
        raw_sig = sig_path.read_text(encoding="utf-8")
        for label, raw in (("demo", raw_demo), ("signet", raw_sig)):
            self.assertNotIn("C:\\Users\\", raw, f"local Windows path leaked in {label} receipt")
            self.assertNotIn("/Users/", raw, f"local macOS path leaked in {label} receipt")
            self.assertNotIn("raw_tx_hex", raw, f"raw signed tx hex leaked in {label} receipt")
            self.assertNotIn("tl-demo-oper-token", raw, f"bearer token leaked in {label} receipt")
            self.assertNotIn("tl-demo-read-token", raw, f"bearer token leaked in {label} receipt")

        demo = json.loads(raw_demo)
        self.assertEqual(demo["schema"], "tl-espresso-regtest-demo-receipt/v1")
        self.assertEqual(demo["final_reconciliation"]["credited_deposits_sats"], 1_200_000)
        self.assertEqual(demo["final_reconciliation"]["confirmed_withdrawals_sats"], 750_000)
        self.assertEqual(demo["final_reconciliation"]["confirmed_fees_sats"], 5_000)
        self.assertEqual(demo["final_reconciliation"]["remaining_reserve_sats"], 445_000)
        self.assertTrue(demo["final_reconciliation"]["exact_conservation"])
        self.assertTrue(demo["epoch_1"]["mempool_accepted_standard"])
        self.assertTrue(demo["epoch_1"]["whir_verifier_honest_accepted"])
        self.assertTrue(demo["epoch_1"]["whir_verifier_tampered_rejected"])
        self.assertTrue(demo["epoch_1"]["rust_sidecar_honest_valid"])
        self.assertTrue(demo["epoch_1"]["rust_sidecar_tampered_rejected"])
        self.assertTrue(demo["epoch_1"]["rust_sidecar_outputs_hash_matches_utxoref"])
        self.assertTrue(demo["epoch_1"]["rust_sidecar_outputs_hash_matches_tradelayer"])
        self.assertTrue(demo["restart_recovery"]["rpc_server_restarted_from_fsynced_wal"])
        self.assertTrue(demo["epoch_2_and_reorg_recovery"]["conflicting_rbf_proposal_blocked_during_reorg"])
        self.assertTrue(demo["epoch_2_and_reorg_recovery"]["exact_rebroadcast_txid_matched"])
        self.assertTrue(demo["epoch_2_and_reorg_recovery"]["rust_sidecar_outputs_hash_matches_utxoref"])
        self.assertTrue(demo["epoch_2_and_reorg_recovery"]["rust_sidecar_outputs_hash_matches_tradelayer"])
        self.assertTrue(demo["signet_isolation_and_gate"]["signet_coauth_blocked_by_scope_gate"])
        self.assertFalse(demo["final_reconciliation"]["proof_claims_ep2"]["tradelayer_economic_validity_verified"])
        self.assertFalse(demo["qualification"]["production_qualified"])
        self.assertFalse(demo["qualification"]["post_quantum_certified"])
        self.assertFalse(demo["qualification"]["public_signet_broadcast_approved"])
        self.assertFalse(demo["qualification"]["covenant_cross_input_binding_enforced"])

        sig = json.loads(raw_sig)
        self.assertTrue(sig["live_offline_dryrun"]["preflight_passed"])
        self.assertEqual(sig["live_offline_dryrun"]["genesis_hash"], SIGNET_GENESIS_HASH)
        self.assertFalse(sig["config"]["broadcast_allowed"])
        self.assertFalse(sig["qualification"]["public_signet_broadcast_approved"])


if __name__ == "__main__":
    unittest.main()
