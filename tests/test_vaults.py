"""Unit and negative-control tests for Espresso Vaults v1, PQSB interface, and proof bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from espressovm.pqsb_interface import (
    EXCLUDED_UNLICENSED_PQSB_FILES,
    PINNED_PQSB_COMMIT,
    build_custody_profile_catalog,
    inspect_pqsb_authorization_semantics,
)
from espressovm.settlement_proof import (
    PQGC05_GOLDEN_CIRCUIT_DIGEST,
    SIGNET_GENESIS_HASH,
    W5_MAX_AMOUNT_SATS,
    build_shz_settlement_bundle,
    evaluate_complete_garbled_flock_status,
    evaluate_risc0_public_state_evidence,
    evaluate_w5_spartan_whir_compatibility,
    shz_inverse_payout_sats,
    shz_margin_for_leverage_bps,
    verify_pinned_flock_boundary_receipt,
    verify_pinned_gsv_authority_gym_receipt,
    verify_pinned_native_flock_receipt,
    verify_pinned_signet_causal_dispute_receipt,
    verify_pinned_signet_stark_receipt,
)
from espressovm.vaults import (
    AuthorizationStatus,
    EspressoVaultAdapter,
    POLICY_VERSION,
    VAULT_SCHEMA,
    VaultError,
    VaultStatus,
    build_signet_isolated_staging_config,
    build_signet_readonly_config,
)


def _sample_statement():
    return build_shz_settlement_bundle(
        vault_id="shz-esp-vault-01",
        network="regtest",
        policy_version=POLICY_VERSION,
        custody_profile="espresso_reserve_reduced_422_n74",
        epoch_id="epoch-0001",
        statement_id="shz-espresso-01-epoch-0001",
        vault_funding_outpoint=("11" * 32, 0),
        vault_funded_amount_sats=200_000,
        usd_notional=100,
        entry_price_usd=100_000,
        long_leverage_bps=20_000,
        short_leverage_bps=10_000,
        oracle_price_usd=110_000,
        epoch_split_fee_sats=2_500,
        release_utxo_outpoint=("22" * 32, 0),
        release_script_pubkey_hex="0014" + "aa" * 20,
        beneficiary_spk_hex="0014" + "bb" * 20,
        recovery_spk_hex="0014" + "cc" * 20,
        withdrawal_fee_sats=2_500,
        max_fee_sats=3_000,
        dispute_window_blocks=6,
        csv_delay_blocks=6,
        withdrawal_tx_bytes_sha256="dd" * 32,
    )


class EspressoVaultsV1Tests(unittest.TestCase):
    def test_shz_exact_integer_payoff_parity(self) -> None:
        # Matches SatsHedgeZero/crates/shz-margin/src/lib.rs & ui/test_workbench.mjs
        self.assertEqual(shz_margin_for_leverage_bps(100, 100_000, 20_000), 50_000)
        self.assertEqual(shz_margin_for_leverage_bps(100, 100_000, 10_000), 100_000)
        long_s, short_s, fee = shz_inverse_payout_sats(
            usd_notional=100,
            entry_price_usd=100_000,
            long_margin_sats=50_000,
            short_margin_sats=100_000,
            settlement_price_usd=110_000,
        )
        self.assertEqual((long_s, short_s, fee), (59_091, 90_909, 0))
        self.assertEqual(long_s + short_s, 150_000)

        # $1,000 @ $100k -> $200k (5x long / 1x short): Long 700,000 / Short 500,000
        long2, short2, fee2 = shz_inverse_payout_sats(
            usd_notional=1_000,
            entry_price_usd=100_000,
            long_margin_sats=200_000,
            short_margin_sats=1_000_000,
            settlement_price_usd=200_000,
        )
        self.assertEqual((long2, short2, fee2), (700_000, 500_000, 0))

    def test_pqsb_interface_and_custody_catalog(self) -> None:
        catalog = build_custody_profile_catalog()
        self.assertIn("espresso_reserve_reduced_422_n74", catalog)
        self.assertIn("espresso_assertion_reduced_422_n74", catalog)
        self.assertIn("espresso_standalone_p2wsh_l64", catalog)
        self.assertIn("shz_taproot_dlc_p2tr_v0", catalog)
        self.assertIn("wallet_p2wpkh_bip68_comparator", catalog)

        r422 = catalog["espresso_reserve_reduced_422_n74"]
        self.assertTrue(r422.fits_standard_relay)
        self.assertTrue(r422.one_time_pool_required)
        self.assertFalse(r422.compatible_with_taproot_musig2)
        self.assertEqual(r422.security_qualification, "UNVERIFIED")

        p2tr = catalog["shz_taproot_dlc_p2tr_v0"]
        self.assertTrue(p2tr.compatible_with_taproot_musig2)
        self.assertFalse(p2tr.one_time_pool_required)

        audit = inspect_pqsb_authorization_semantics()
        self.assertEqual(audit["pinned_commit"], PINNED_PQSB_COMMIT)
        self.assertEqual(audit["excluded_unlicensed_files_count"], len(EXCLUDED_UNLICENSED_PQSB_FILES))
        self.assertFalse(audit["multisig_and_taproot_boundary"]["drop_in_compatible_with_shz_musig2_p2tr"])
        self.assertEqual(audit["security_qualification"], "UNVERIFIED")
        self.assertFalse(audit["release_qualified"])

    def test_proof_backends_fail_closed_and_network_separation(self) -> None:
        stmt, _, _, _, vbin = _sample_statement()
        self.assertEqual(len(vbin) <= 8192, True)
        self.assertEqual(stmt.withdrawal_sats, 59_091)
        self.assertEqual(stmt.remaining_collateral_sats, 135_909)
        self.assertEqual(
            stmt.withdrawal_sats + stmt.remaining_collateral_sats + stmt.epoch_split_fee_sats + stmt.withdrawal_fee_sats,
            stmt.vault_funded_amount_sats,
        )

        # Valid pinned native Flock receipt passes
        good_receipt = {
            "backend_id": "native_flock_circuit_mode",
            "statement_id": stmt.statement_id,
            "network": stmt.network,
            "public_192b_sha256": stmt.public_192b_sha256,
            "verifier_input_sha256": stmt.verifier_input_sha256,
            "policy_digest": stmt.policy_digest,
            "terminal_metadata_root": stmt.terminal_metadata_root,
            "payout_amount_sats": stmt.withdrawal_sats,
            "circuit_or_spec_digest": PQGC05_GOLDEN_CIRCUIT_DIGEST,
            "proof_bytes": 163_207,
            "honest_verdict": "accepted",
            "negative_controls_checked": 3,
            "negative_controls_rejected": 3,
            "custody_authorized": False,
            "release_qualified": False,
        }
        v_ok = verify_pinned_native_flock_receipt(stmt, good_receipt)
        self.assertTrue(v_ok.proof_accepted)
        self.assertFalse(v_ok.custody_authorized)
        self.assertEqual(v_ok.security_qualification, "UNVERIFIED")

        # Tampered payout (+1 sat) or overclaimed custody_authorized MUST be rejected
        for field, val in [
            ("payout_amount_sats", stmt.withdrawal_sats + 1),
            ("public_192b_sha256", "00" * 32),
            ("honest_verdict", "rejected"),
            ("negative_controls_rejected", 2),
            ("custody_authorized", True),
        ]:
            bad = dict(good_receipt, **{field: val})
            v_bad = verify_pinned_native_flock_receipt(stmt, bad)
            self.assertFalse(v_bad.proof_accepted, f"expected rejection on {field}")

        # W5 fits 20-bit bound (< 1,048,576 sats)
        w5 = evaluate_w5_spartan_whir_compatibility(stmt)
        self.assertEqual(w5.verification_status, "BLOCKED_HOSTED_RUN_REQUIRED")
        self.assertFalse(w5.proof_accepted)
        self.assertLessEqual(stmt.release_funded_sats, W5_MAX_AMOUNT_SATS)

        # Complete garbled Flock honestly reports BLOCKED_COMPILER_UNAVAILABLE
        gf = evaluate_complete_garbled_flock_status(stmt)
        self.assertEqual(gf.verification_status, "BLOCKED_COMPILER_UNAVAILABLE")
        self.assertFalse(gf.proof_accepted)

        # Historical Testnet4 RISC Zero proof MUST NOT certify Signet continuous state
        r0 = evaluate_risc0_public_state_evidence(
            target_network="signet",
            proof_network="testnet4",
            proof_window="0..4 & 3980..3992",
            statement_id=stmt.statement_id,
            policy_digest=stmt.policy_digest,
            terminal_metadata_root=stmt.terminal_metadata_root,
            public_192b_sha256=stmt.public_192b_sha256,
            verifier_input_sha256=stmt.verifier_input_sha256,
            payout_amount_sats=stmt.withdrawal_sats,
        )
        self.assertEqual(r0.verification_status, "BLOCKED_NETWORK_PROFILE_MISSING")
        self.assertFalse(r0.proof_accepted)

    def test_full_8_step_lifecycle_restart_reorg_and_signet_scope_gate(self) -> None:
        stmt, _, _, _, _ = _sample_statement()
        good_receipt = {
            "backend_id": "native_flock_circuit_mode",
            "statement_id": stmt.statement_id,
            "network": stmt.network,
            "public_192b_sha256": stmt.public_192b_sha256,
            "verifier_input_sha256": stmt.verifier_input_sha256,
            "policy_digest": stmt.policy_digest,
            "terminal_metadata_root": stmt.terminal_metadata_root,
            "payout_amount_sats": stmt.withdrawal_sats,
            "honest_verdict": "accepted",
            "negative_controls_checked": 2,
            "negative_controls_rejected": 2,
            "custody_authorized": False,
            "release_qualified": False,
        }
        verdict = verify_pinned_native_flock_receipt(stmt, good_receipt)

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "vaults.sqlite"
            adapter = EspressoVaultAdapter(db)
            try:
                # 1. Register vault
                v = adapter.register_vault(
                    vault_id=stmt.vault_id,
                    network="regtest",
                    custody_profile=stmt.custody_profile,
                    funding_txid=stmt.vault_funding_outpoint[0],
                    funding_vout=stmt.vault_funding_outpoint[1],
                    funding_script_pubkey_hex="0020" + "11" * 32,
                    funded_amount_sats=200_000,
                    policy_digest=stmt.policy_digest,
                )
                self.assertEqual(v.schema, VAULT_SCHEMA)
                self.assertEqual(v.status, VaultStatus.REGISTERED.value)

                # 2. Observe deposit
                v = adapter.observe_deposit(
                    stmt.vault_id,
                    observed_txid=stmt.vault_funding_outpoint[0],
                    observed_vout=0,
                    observed_amount_sats=200_000,
                    observed_script_pubkey_hex="0020" + "11" * 32,
                    confirmations=1,
                    block_hash="aa" * 32,
                )
                self.assertEqual(v.available_collateral_sats, 200_000)

                # 3. Reserve margin
                v = adapter.reserve_margin(
                    stmt.vault_id,
                    epoch_id=stmt.epoch_id,
                    usd_notional=100,
                    entry_price_usd=100_000,
                    long_leverage_bps=20_000,
                    short_leverage_bps=10_000,
                )
                self.assertEqual(v.available_collateral_sats, 50_000)
                self.assertEqual(v.reserved_collateral_sats, 150_000)

                # 4 & 5. Oracle settlement + payout commitment
                v = adapter.settle_epoch_with_oracle(
                    stmt.vault_id,
                    epoch_id=stmt.epoch_id,
                    oracle_price_usd=110_000,
                    beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                    epoch_split_fee_sats=2_500,
                    withdrawal_fee_sats=2_500,
                )
                self.assertEqual(v.payout_commitment_sha256, stmt.payout_commitment_sha256)

                # Negative: cannot withdraw BEFORE proof verification
                with self.assertRaises(VaultError):
                    adapter.prepare_withdrawal(
                        stmt.vault_id,
                        beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                        withdrawal_sats=59_091,
                        epoch_split_fee_sats=2_500,
                        withdrawal_fee_sats=2_500,
                        csv_delay_blocks=6,
                        dispute_window_blocks=6,
                        tx_fingerprint="ee" * 32,
                        rollover_outpoint="22" * 32 + ":1",
                        rollover_script_pubkey_hex="0020" + "33" * 32,
                    )

                # 6. Apply actual verifier verdict
                v = adapter.apply_proof_verdict(stmt.vault_id, stmt, verdict)
                self.assertTrue(v.proof_accepted)
                self.assertFalse(v.custody_authorized)

                # Negative: PQSB rollover to same scriptPubKey MUST be refused
                with self.assertRaises(VaultError):
                    adapter.prepare_withdrawal(
                        stmt.vault_id,
                        beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                        withdrawal_sats=59_091,
                        epoch_split_fee_sats=2_500,
                        withdrawal_fee_sats=2_500,
                        csv_delay_blocks=6,
                        dispute_window_blocks=6,
                        tx_fingerprint="ee" * 32,
                        rollover_outpoint="22" * 32 + ":1",
                        rollover_script_pubkey_hex="0020" + "11" * 32,
                    )

                # 7. Prepare withdrawal (explicit blocked BitVM authorization state)
                raw_tx = b"synthetic-canonical-withdrawal-tx-bytes"
                fp = hashlib.sha256(raw_tx).hexdigest()
                v = adapter.prepare_withdrawal(
                    stmt.vault_id,
                    beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                    withdrawal_sats=59_091,
                    epoch_split_fee_sats=2_500,
                    withdrawal_fee_sats=2_500,
                    csv_delay_blocks=6,
                    dispute_window_blocks=6,
                    tx_fingerprint=fp,
                    rollover_outpoint="22" * 32 + ":1",
                    rollover_script_pubkey_hex="0020" + "33" * 32,
                    mode="bitvm_proof_conditioned",
                )
                self.assertEqual(
                    v.authorization_status,
                    AuthorizationStatus.BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED.value,
                )
                self.assertFalse(v.custody_authorized)
                self.assertEqual(v.remaining_rollover_collateral_sats, 135_909)

                # Conflicting one-time PQSB reservation MUST fail
                with self.assertRaises(PermissionError):
                    adapter.disclosure.reserve(stmt.vault_id, "ff" * 32)

                # 8. Confirmed reconciliation
                v = adapter.reconcile_confirmed_settlement(
                    stmt.vault_id,
                    confirmed_txid="33" * 32,
                    raw_tx_bytes=raw_tx,
                    tx_fingerprint=fp,
                    block_hash="bb" * 32,
                )
                self.assertEqual(v.status, VaultStatus.SETTLEMENT_CONFIRMED.value)
            finally:
                adapter.close()

            # 9. Process restart + reorg recovery on disk-backed SQLite
            restarted = EspressoVaultAdapter(db)
            try:
                v = restarted.record_restart_recovery(stmt.vault_id)
                self.assertEqual(v.restart_count, 1)
                self.assertEqual(v.sticky_reservation_fingerprint, fp)
                v = restarted.handle_reorg(stmt.vault_id, invalidated_block_hash="bb" * 32)
                self.assertEqual(v.reorg_count, 1)
                self.assertEqual(v.sticky_reservation_fingerprint, fp)
                self.assertEqual(v.status, VaultStatus.REORG_RECOVERING.value)
                v = restarted.reconcile_confirmed_settlement(
                    stmt.vault_id,
                    confirmed_txid="33" * 32,
                    raw_tx_bytes=raw_tx,
                    tx_fingerprint=fp,
                    block_hash="cc" * 32,
                )
                self.assertEqual(v.recovery_status, "REORG_RECONFIRMED_EXACT_BYTES")

                # Signet read-only scope gate test
                s_cfg = build_signet_readonly_config()
                self.assertTrue(s_cfg.read_only)
                self.assertFalse(s_cfg.broadcast_allowed)
                self.assertFalse(s_cfg.risc0_testnet4_usable_for_signet)

                restarted.register_vault(
                    vault_id="signet-observer-01",
                    network="signet",
                    custody_profile="espresso_reserve_reduced_422_n74",
                    funding_txid="44" * 32,
                    funding_vout=0,
                    funding_script_pubkey_hex="0020" + "44" * 32,
                    funded_amount_sats=200_000,
                    policy_digest="55" * 32,
                )
                with self.assertRaises(PermissionError):
                    restarted.prepare_withdrawal(
                        "signet-observer-01",
                        beneficiary_spk_hex="0014" + "bb" * 20,
                        withdrawal_sats=59_091,
                        epoch_split_fee_sats=2_500,
                        withdrawal_fee_sats=2_500,
                        csv_delay_blocks=6,
                        dispute_window_blocks=6,
                        tx_fingerprint="66" * 32,
                        rollover_outpoint=None,
                        rollover_script_pubkey_hex=None,
                    )
            finally:
                restarted.close()

    def test_signet_stark_and_causal_dispute_validators_fail_closed(self) -> None:
        stmt, _, _, _, _ = _sample_statement()
        j0 = b"SGZK\x01\x00" + b"\x11" * 144
        j1 = b"SGZK\x01\x01" + b"\x22" * 212
        img = "ab" * 32
        good_stark = {
            "schema": "pq-signet01-stark-receipt/v1",
            "network": "signet",
            "genesis_hash": SIGNET_GENESIS_HASH,
            "bip325_magic_verified": "ecc7daa2",
            "testnet4_genesis_rejected_control": True,
            "risc0_version": "3.1.0",
            "claims": {
                "signet_genesis": {
                    "mode": 0,
                    "image_id": img,
                    "journal_hex": j0.hex(),
                    "journal_sha256": hashlib.sha256(j0).hexdigest(),
                    "proof_bytes": 210000,
                    "segments": 1,
                    "verify_controls_passed": 3,
                    "hashfn": "poseidon2",
                    "dev_mode": False,
                    "groth16_wrapper": False,
                },
                "signet_tip": {
                    "mode": 1,
                    "image_id": img,
                    "journal_hex": j1.hex(),
                    "journal_sha256": hashlib.sha256(j1).hexdigest(),
                    "proof_bytes": 230000,
                    "segments": 1,
                    "verify_controls_passed": 3,
                    "hashfn": "poseidon2",
                    "dev_mode": False,
                    "groth16_wrapper": False,
                },
            },
            "canonical_chain_selection": False,
            "full_utxo_consensus": False,
            "offchain_verification_only": True,
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        v_ok = evaluate_risc0_public_state_evidence(
            target_network="signet",
            proof_network="signet",
            proof_window="0..4 + 334997..335009",
            statement_id=stmt.statement_id,
            policy_digest=stmt.policy_digest,
            terminal_metadata_root=stmt.terminal_metadata_root,
            public_192b_sha256=stmt.public_192b_sha256,
            verifier_input_sha256=stmt.verifier_input_sha256,
            payout_amount_sats=stmt.withdrawal_sats,
            signet_stark_receipt=good_stark,
        )
        self.assertTrue(v_ok.proof_accepted)
        self.assertEqual(v_ok.verification_status, "VERIFIED_SIGNET_STARK_HEADER_EVIDENCE")
        self.assertFalse(v_ok.custody_authorized)
        self.assertEqual(v_ok.security_qualification, "UNVERIFIED")

        # Tamper controls: dev_mode=True and wrong BIP-325 magic MUST fail closed
        bad_dev = json.loads(json.dumps(good_stark))
        bad_dev["claims"]["signet_tip"]["dev_mode"] = True
        v_bad = verify_pinned_signet_stark_receipt(
            bad_dev,
            statement_id=stmt.statement_id,
            policy_digest=stmt.policy_digest,
            terminal_metadata_root=stmt.terminal_metadata_root,
            public_192b_sha256=stmt.public_192b_sha256,
            verifier_input_sha256=stmt.verifier_input_sha256,
            payout_amount_sats=stmt.withdrawal_sats,
        )
        self.assertFalse(v_bad.proof_accepted)
        self.assertIn("signet_tip_dev_mode_forbidden", v_bad.reason)

        # Isolated Signet staging config preserves public broadcast block
        iso = build_signet_isolated_staging_config()
        self.assertTrue(iso["isolated_execution_authorized"])
        self.assertFalse(iso["public_broadcast_allowed"])
        self.assertEqual(iso["bip325_coinbase_magic"], "ecc7daa2")

        # Causal Signet dispute, real-GSV gym, and Flock boundary validators
        ok_dispute = {
            "schema": "shz-espresso-signet-causal-dispute/v1",
            "network": "signet",
            "observed_genesis_hash": SIGNET_GENESIS_HASH,
            "bip325_coinbase_magic": "ecc7daa2",
            "acceptnonstdtxn": 0,
            "nonstandard_relay_probe": {"nonstd_probe_rejected": True},
            "branch_a_honest_timeout_release": {
                "exact_satoshi_conservation": True,
                "wrong_preimage_slash_rejected": True,
                "premature_csv_rejected": True,
                "honest_release_mined_at_depth_6": True,
                "rollover_utxo_unspent": True,
                "signet_restart_durable": True,
                "signet_reorg_invalidate_reconsider_verified": True,
            },
            "branch_b_dishonest_causal_disprove_slash": {
                "exact_satoshi_conservation": True,
                "garbler_alone_setup_slash_rejected": True,
                "causal_disprove_slash_mined_at_depth_1": True,
                "slashed_asserter_csv_spend_rejected": True,
                "rollover_utxo_unspent": True,
            },
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        self.assertEqual(verify_pinned_signet_causal_dispute_receipt(ok_dispute), (True, []))
        bad_dispute = json.loads(json.dumps(ok_dispute))
        bad_dispute["branch_b_dishonest_causal_disprove_slash"]["garbler_alone_setup_slash_rejected"] = False
        ok_flag, errs = verify_pinned_signet_causal_dispute_receipt(bad_dispute)
        self.assertFalse(ok_flag)
        self.assertIn("branch_b_garbler_alone_setup_slash_rejected_false", errs)

        ok_gsv = {
            "schema": "pqgc06-real-gsv-authority-gym/v1",
            "gsv_commit": "af374b4a5bb5a805ecaea749c61ff446986e8f10",
            "honest_and2_truth_table": [{"matched": True} for _ in range(4)],
            "pre_hmac_swapped_output_attacks": [
                {"hmac_delivery_authenticated": True, "independent_semantic_oracle_passed": False}
                for _ in range(2)
            ],
            "wrong_function_substitution_counterexample": {
                "profile_nonfree_gates_identical": True,
                "profile_only_check_fooled": True,
            },
            "shz_eq64_real_gsv_sessions": {
                "nonfree_gates": 63,
                "honest_59091_eq_59091": {"decoded_accept": True, "active_label_matches_h_reject": False},
                "dishonest_59092_ne_59091": {"decoded_reject": True, "active_label_matches_h_reject": True},
            },
            "durable_controller_lifecycle": {
                "restarted_controller_conflicting_replay_rejected": True,
                "crash_after_claim_idempotent_recovery": True,
                "software_only_disk_rollback_counterexample_observed": True,
                "simulated_monotonic_counter_detects_rollback": True,
            },
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        self.assertEqual(verify_pinned_gsv_authority_gym_receipt(ok_gsv), (True, []))

        ok_fb = {
            "schema": "pqgc06-authoritative-flock-boundary/v1",
            "separate_os_processes": True,
            "canonical_shz_circuit_digest": PQGC05_GOLDEN_CIRCUIT_DIGEST,
            "canonical_authoritative_accepted": True,
            "dual_copy_outpoint_substitution_attack": {
                "raw_relation_accepts_peer_record": True,
                "authoritative_verifier_rejects_substitution": True,
                "authoritative_verifier_status": "crypto_rejected",
            },
            "malformed_fm06_parser_controls": {"controls_tested": 15, "all_classified_parser_rejected": True},
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
        }
        self.assertEqual(verify_pinned_flock_boundary_receipt(ok_fb), (True, []))


if __name__ == "__main__":
    unittest.main()
