"""Unit tests for EspressoVM settlement policy, disclosure, accounting, authorization, semantics, qualification, BitVM3+WHIR, and bundle."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from espressovm import MANIFESTS_DIR, RECEIPTS_DIR
from espressovm.accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_SCRIPT_OPS_CONSENSUS,
    fits_standard_p2wsh,
    full_accounting_report,
    script_number_size,
    wrapped_budget,
)
from espressovm.architectures import build_architecture_comparison
from espressovm.batch_dlc import build_batch_dlc_settlement_report
from espressovm.thermal_scheduling import build_thermal_reliability_audit
from espressovm.authorization import (
    compute_classical_bound,
    compute_quantum_estimate,
    estimate_signer_trials,
    falling_factorial,
)
from espressovm.bft_disclosure import (
    run_bft_disclosure_service_audit,
    verify_bft_reservation_certificate,
    verify_ed25519_rfc8032_vector,
    verify_equivocation_fraud_proof,
    verify_handover_certificate,
)
from espressovm.bundle import build_evidence_bundle, verify_evidence_bundle
from espressovm.experimental_pq_consensus import run_experimental_pq_consensus_audit
from espressovm.native_pq_comparator import (
    SIMULATED_CONSENSUS_TAG,
    SHRINCS_STATEFUL_SIG_BYTES,
    bip119_ctv_template_hash,
    shrincs_stateful_keygen,
    shrincs_stateful_sign,
    shrincs_stateful_verify,
)
from espressovm.pq_bft_disclosure import (
    PqMultiProcessBftCluster,
    verify_pq_bft_certificate,
    verify_pq_equivocation_fraud_proof,
    verify_pq_handover_certificate,
)
from espressovm.pq_sigs import (
    ML_DSA_44_PK_BYTES,
    ML_DSA_44_SIG_BYTES,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_128S,
    ml_dsa_44_keygen_from_seed,
    ml_dsa_44_sign,
    ml_dsa_44_verify,
    slh_dsa_keygen_from_seed,
    slh_dsa_sign,
    slh_dsa_verify,
)
from espressovm.regtest import _kaplan_meier_cohort_analysis
from espressovm.settlement_sim import run_end_to_end_settlement_simulation
from espressovm.cli import main as cli_main
from espressovm.disclosure import (
    DomainState,
    DurableSQLiteLedger,
    ReplicatedReservationAuthority,
    run_finite_disclosure_model,
    run_replicated_disclosure_audit,
)
from espressovm.policy import (
    CustodyDomain,
    SettlementPolicy,
    TransactionCommitment,
    evaluate_terminal_settlement,
    synthetic_holding_policy_matrix,
    validate_distinct_domains,
)
from espressovm.proof_system import (
    Groth16BitVM2Comparator,
    PinnedSpartanWhirVerifier,
    WHIRGarbledBitVM3Verifier,
    build_bitvm3_whir_resource_study,
    build_synthetic_whir_fixture,
)
from espressovm.qualification import generate_espressovm09_report
from espressovm.replicated_service import run_multiprocess_disclosure_service_audit
from espressovm.semantics import (
    CertificateTarget,
    EvidenceScope,
    RefinementCertificate,
    audit_numeric_encodings,
    decode_script_num,
    encode_script_num,
    verify_certificate_binding,
)


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = SettlementPolicy(
            policy_id="test-pol-1",
            funded_outpoint=("aa" * 32, 0),
            funded_amount_sats=300_000,
            funded_script_pubkey_hex="0020" + "11" * 32,
            honest_beneficiary_spk_hex="0014" + "22" * 20,
            recovery_beneficiary_spk_hex="0014" + "33" * 20,
            expected_honest_payout_sats=270_000,
            expected_recovery_payout_sats=270_000,
            max_fee_sats=40_000,
            dispute_window_blocks=6,
        )

    def test_holding_matrix_32_valuations(self) -> None:
        r = synthetic_holding_policy_matrix()
        self.assertEqual(r["valuations"], 32)
        self.assertEqual(r["accepted"], 1)
        self.assertEqual(r["rejected"], 31)

    def test_distinct_domains_reject_overlap(self) -> None:
        d1 = CustodyDomain("A", ("11" * 32, 0), 100_000, b"scriptA", (b"\x01" * 20,))
        d2 = CustodyDomain("B", ("22" * 32, 0), 100_000, b"scriptB", (b"\x02" * 20,))
        validate_distinct_domains((d1, d2), (b"\x03" * 20,), expected_count=2)
        with self.assertRaises(ValueError):
            validate_distinct_domains((d1, CustodyDomain("B", ("22" * 32, 0), 100_000, b"scriptB", (b"\x01" * 20,))))

    def test_custody_safety_and_completion_separated(self) -> None:
        tx = TransactionCommitment(
            stage="terminal",
            branch="release",
            inputs=(self.policy.funded_outpoint,),
            outputs=((270_000, self.policy.honest_beneficiary_spk_hex),),
            csv_delay_blocks=6,
            committed_script_sha256="11" * 32,
            policy_digest=self.policy.digest(),
            tx_bytes_sha256="44" * 32,
        )
        ok = evaluate_terminal_settlement(self.policy, tx, is_honest_claim=True, confirmed=True)
        self.assertTrue(ok.policy_conformed)
        self.assertTrue(ok.legitimate_completion)
        self.assertEqual(ok.diverted_principal_sats, 0)

        censored = evaluate_terminal_settlement(self.policy, tx, is_honest_claim=True, confirmed=False, censored=True)
        self.assertTrue(censored.policy_conformed)
        self.assertFalse(censored.unauthorized_release)
        self.assertFalse(censored.legitimate_completion)

        short_csv = TransactionCommitment(
            stage="terminal",
            branch="release",
            inputs=(self.policy.funded_outpoint,),
            outputs=((270_000, self.policy.honest_beneficiary_spk_hex),),
            csv_delay_blocks=2,
            committed_script_sha256="11" * 32,
            policy_digest=self.policy.digest(),
            tx_bytes_sha256="55" * 32,
        )
        bad_csv = evaluate_terminal_settlement(self.policy, short_csv, is_honest_claim=True, confirmed=True)
        self.assertFalse(bad_csv.policy_conformed)
        self.assertTrue(bad_csv.unauthorized_release)
        self.assertEqual(bad_csv.rejection_reason, "csv_window_shortened")

        diverted = TransactionCommitment(
            stage="terminal",
            branch="recovery",
            inputs=(self.policy.funded_outpoint,),
            outputs=((270_000, "0014" + "99" * 20),),
            csv_delay_blocks=0,
            committed_script_sha256="11" * 32,
            policy_digest=self.policy.digest(),
            tx_bytes_sha256="66" * 32,
        )
        div = evaluate_terminal_settlement(self.policy, diverted, is_honest_claim=False, confirmed=True)
        self.assertFalse(div.policy_conformed)
        self.assertTrue(div.unauthorized_release)
        self.assertEqual(div.diverted_principal_sats, 270_000)


class DisclosureTests(unittest.TestCase):
    def test_durable_sqlite_stickiness_reorg_and_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "ledger.sqlite3"
            led = DurableSQLiteLedger(db)
            led.register_domain("dom-A", "aa" * 32, "pp" * 32)
            led.register_domain("dom-B", "bb" * 32, "pp" * 32)
            rec = led.reserve("dom-A", "fp-1")
            self.assertEqual(rec.state, DomainState.RESERVED)
            self.assertEqual(rec.reserved_fingerprint, "fp-1")
            # Idempotent replay permitted
            self.assertEqual(led.reserve("dom-A", "fp-1").reserved_fingerprint, "fp-1")
            # Conflicting reservation denied
            with self.assertRaises(PermissionError):
                led.reserve("dom-A", "fp-2")
            # Confirm, reorg, restart persistence
            led.confirm_exact_bytes("dom-A", b"raw-tx-1", "fp-1")
            led.handle_reorg("dom-A")
            led.close()

            led2 = DurableSQLiteLedger(db)
            try:
                rec2 = led2.get_record("dom-A")
                self.assertEqual(rec2.state, DomainState.RESERVED)
                self.assertEqual(rec2.reserved_fingerprint, "fp-1")
                # Unmediated conflicting observation quarantines dom-A without affecting dom-B
                q = led2.observe_unmediated("dom-A", "fp-evil")
                self.assertEqual(q.state, DomainState.QUARANTINED)
                self.assertEqual(led2.get_record("dom-B").state, DomainState.UNRESERVED)
                with self.assertRaises(PermissionError):
                    led2.reserve("dom-A", "fp-1")
            finally:
                led2.close()

    def test_finite_disclosure_model(self) -> None:
        r = run_finite_disclosure_model()
        self.assertEqual(r["invariant_violations"], 0)
        self.assertTrue(r["negative_control_split_brain_permits_conflict"])
        self.assertGreater(r["reachable_states"], 50)

    def test_replicated_disclosure_authority_consistency_availability_and_rollback(self) -> None:
        rep = run_replicated_disclosure_audit()
        sc = rep["scenarios"]
        self.assertTrue(sc["crash_and_exact_byte_recovery_N3_Q2"]["exact_byte_recovery_under_1_crash"])
        self.assertTrue(sc["crash_and_exact_byte_recovery_N3_Q2"]["conflicting_spend_rejected_under_1_crash"])
        self.assertTrue(sc["crash_and_exact_byte_recovery_N3_Q2"]["unavailable_under_2_crashes"])
        self.assertTrue(sc["crash_and_exact_byte_recovery_N3_Q2"]["global_consistency_preserved_during_outage"])
        self.assertTrue(sc["network_partition_N3_Q2"]["minority_partition_unavailable"])
        self.assertTrue(sc["network_partition_N3_Q2"]["global_consistency_preserved"])
        self.assertTrue(sc["negative_control_silent_storage_rollback_N3_Q2"]["rollback_induced_conflicting_commit"])
        self.assertFalse(sc["negative_control_silent_storage_rollback_N3_Q2"]["global_consistency_holds"])
        self.assertTrue(sc["negative_control_nonintersecting_split_brain_N4_Q2"]["split_brain_induced_conflicting_commit"])
        self.assertTrue(rep["separated_obligations"]["consistency_and_availability_are_distinct"])
        auth = ReplicatedReservationAuthority(3, 2)
        self.assertTrue(auth.strict_quorum_intersection)

    def test_multiprocess_replicated_disclosure_service_operational_suite(self) -> None:
        svc = run_multiprocess_disclosure_service_audit()
        self.assertEqual(svc["schema"], "espressovm-multiprocess-disclosure-service-v1")
        ab = svc["authenticated_evidence_binding"]
        self.assertTrue(ab["binds_reservation_id"])
        self.assertTrue(ab["binds_immutable_policy_digest"])
        self.assertTrue(ab["binds_exact_payload_sha256"])
        self.assertTrue(ab["tampered_policy_digest_rejected"])
        self.assertTrue(ab["tampered_payload_sha256_rejected"])

        ops = svc["operational_scenarios"]
        self.assertEqual(ops["quorum_commit_N3_Q2"]["distinct_os_process_count"], 3)
        self.assertTrue(ops["quorum_commit_N3_Q2"]["committed"])
        self.assertTrue(ops["quorum_commit_N3_Q2"]["all_signatures_valid"])
        self.assertTrue(ops["hard_kill_crash_and_exact_byte_recovery"]["restarted_with_new_os_pid"])
        self.assertTrue(ops["hard_kill_crash_and_exact_byte_recovery"]["exact_bytes_recovered_under_1_crash"])
        self.assertTrue(ops["hard_kill_crash_and_exact_byte_recovery"]["conflicting_spend_rejected_under_1_crash"])
        self.assertTrue(ops["hard_kill_crash_and_exact_byte_recovery"]["exact_bytes_recovered_after_restart"])
        self.assertTrue(ops["interrupted_torn_write_recovery"]["torn_staging_file_cleaned_on_restart"])
        self.assertTrue(ops["interrupted_torn_write_recovery"]["prior_committed_state_preserved"])
        self.assertTrue(ops["network_partition_isolation"]["minority_partition_unavailable"])
        self.assertTrue(ops["network_partition_isolation"]["majority_partition_rejects_conflict"])
        self.assertTrue(ops["network_partition_isolation"]["majority_partition_permits_exact_replay"])
        self.assertTrue(ops["network_partition_isolation"]["global_consistency_preserved"])
        self.assertTrue(ops["storage_rollback_detection_with_peer_anti_entropy"]["rollback_detected_by_software_anti_entropy"])
        self.assertTrue(ops["storage_rollback_detection_with_peer_anti_entropy"]["conflicting_commit_blocked_by_epoch_floor"])
        self.assertTrue(ops["negative_control_software_only_blind_rollback_limit"]["matches_lean_theorem_rollback_violates_replicated_consistency"])
        self.assertFalse(svc["replica_trust_and_fault_model_boundaries"]["byzantine_fault_tolerance_achieved"])


class AccountingTests(unittest.TestCase):
    def test_number_boundaries(self) -> None:
        self.assertEqual(
            [script_number_size(x) for x in (0, 1, 16, 17, 127, 128, 255, 256, 32767, 32768)],
            [1, 1, 1, 2, 2, 3, 3, 3, 3, 4],
        )

    def test_full_accounting_reproduces_espressovm01_and_03(self) -> None:
        r = full_accounting_report()
        self.assertEqual(r["published_profiles_checked"], 20)
        self.assertEqual(r["published_wrapper_substitutions_checked"], 40)
        self.assertEqual(r["published_wrapper_substitutions_fit"], 0)
        self.assertEqual(r["frontier_examined"], 1388)
        self.assertEqual(r["frontier_feasible_total"], 616)
        self.assertEqual(r["frontier_feasible_grouped_tag"], 338)
        self.assertEqual(len(r["reduced_six_wrappers"]), 6)
        self.assertTrue(all(x["fits_standard_p2wsh"] for x in r["reduced_six_wrappers"]))
        self.assertTrue(all(x["cryptographic_qualification"] == "UNVERIFIED" for x in r["reduced_six_wrappers"]))

    def test_limits(self) -> None:
        self.assertTrue(fits_standard_p2wsh(MAX_P2WSH_SCRIPT_BYTES, MAX_SCRIPT_OPS_CONSENSUS))
        self.assertFalse(fits_standard_p2wsh(MAX_P2WSH_SCRIPT_BYTES + 1, MAX_SCRIPT_OPS_CONSENSUS))
        self.assertFalse(fits_standard_p2wsh(MAX_P2WSH_SCRIPT_BYTES, MAX_SCRIPT_OPS_CONSENSUS + 1))
        b_res, o_res = wrapped_budget(74, (2000, 180), "reserve")
        b_ass, o_ass = wrapped_budget(74, (2000, 180), "assertion")
        self.assertEqual((b_ass - b_res, o_ass - o_res), (5, 4))


class AuthorizationTests(unittest.TestCase):
    def test_classical_and_quantum_bounds_distinct(self) -> None:
        cb80 = compute_classical_bound((56,) + (59,) * 7, 1)
        self.assertAlmostEqual(cb80.total_classical_bits_per_query, 80.0, places=1)
        q80 = compute_quantum_estimate(cb80)
        self.assertLess(q80.idealized_grover_query_bits, cb80.total_classical_bits_per_query / 2.0 + 0.1)
        self.assertFalse(q80.concrete_quantum_security_proved)
        self.assertFalse(q80.meets_nist_level1_128bit_pq)
        self.assertEqual(q80.hash160_preimage_quantum_ceiling_bits, 80.0)

    def test_signer_work_increases_as_pool_shrinks(self) -> None:
        s113 = estimate_signer_trials(113, (56,) + (59,) * 7, 0.325122, layout_key="published_422_n113")
        s74 = estimate_signer_trials(74, (56,) + (59,) * 7, 0.163017, layout_key="reduced_422_n74")
        self.assertGreater(s74["log2_expected_trials"], s113["log2_expected_trials"] + 5.5)
        self.assertGreater(falling_factorial(113, 8), falling_factorial(74, 8))
        self.assertEqual(
            s74["locally_measured_workstation_estimates"]["evidence_class"],
            "DERIVED_FROM_LOCALLY_MEASURED_SOLVER_RATES",
        )
        self.assertEqual(
            s74["upstream_hardware_extrapolations"]["evidence_class"],
            "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED",
        )


class SemanticsAndCertificateTests(unittest.TestCase):
    def test_65793_numeric_encodings(self) -> None:
        r = audit_numeric_encodings()
        self.assertEqual(r["raw_encodings"], 65793)
        self.assertEqual(r["minimal"], 65535)
        self.assertEqual(r["nonminimal"], 258)
        self.assertEqual(r["edge_roundtrips"], 19)
        self.assertTrue(r["five_byte_operands_rejected"])
        with self.assertRaises(ValueError):
            decode_script_num(b"\x80", max_bytes=4, require_minimal=True)
        self.assertEqual(decode_script_num(encode_script_num(-128), require_minimal=True), -128)

    def test_certificate_rejects_all_mismatch_axes(self) -> None:
        target = CertificateTarget("s1", "p1", "rev1", EvidenceScope.LEAN_THEOREM)
        base = RefinementCertificate(
            certificate_id="c1",
            script_sha256="s1",
            policy_digest="p1",
            upstream_revision="rev1",
            evidence_scope=EvidenceScope.LEAN_THEOREM,
            discharged_obligations=("provenance",),
            undischarged_obligations=("full_evalscript",),
            external_assumptions=("core31",),
            lean_theorems=("t1",),
            lean_axioms_used=("propext",),
            contains_sorry=False,
        )
        ok, errs = verify_certificate_binding(base, target)
        self.assertTrue(ok)
        self.assertEqual(errs, [])

        # Wrong script, policy, dependency, scope, sorry, and crypto with open obligations
        cases = [
            RefinementCertificate(**{**base.__dict__, "script_sha256": "s2"}),
            RefinementCertificate(**{**base.__dict__, "policy_digest": "p2"}),
            RefinementCertificate(**{**base.__dict__, "upstream_revision": "rev2"}),
            RefinementCertificate(**{**base.__dict__, "evidence_scope": EvidenceScope.FINITE_MODEL}),
            RefinementCertificate(**{**base.__dict__, "contains_sorry": True}),
            RefinementCertificate(**{**base.__dict__, "lean_axioms_used": ("sorryAx",)}),
        ]
        for bad in cases:
            b_ok, b_errs = verify_certificate_binding(bad, target)
            self.assertFalse(b_ok)
            self.assertTrue(len(b_errs) >= 1)

        crypto_target = CertificateTarget("s1", "p1", "rev1", EvidenceScope.CRYPTOGRAPHIC_QUALIFICATION)
        crypto_cert = RefinementCertificate(**{**base.__dict__, "evidence_scope": EvidenceScope.CRYPTOGRAPHIC_QUALIFICATION})
        c_ok, c_errs = verify_certificate_binding(crypto_cert, crypto_target)
        self.assertFalse(c_ok)
        self.assertIn("undischarged_cryptographic_obligations", c_errs)


class QualificationAndBitVM3Tests(unittest.TestCase):
    def test_espressovm09_all_six_retain_unverified(self) -> None:
        r = generate_espressovm09_report()
        self.assertEqual(r["summary"]["candidates_evaluated"], 6)
        self.assertEqual(r["summary"]["unverified_count"], 6)
        self.assertEqual(r["summary"]["cryptographic_qualifications"], 0)
        for c in r["cases"]:
            self.assertEqual(c["qualification_verdict"], "UNVERIFIED")
            self.assertFalse(c["native_pq_certificate"])
            self.assertFalse(c["scope_bound_certificate"]["crypto_qualification_gate_passed"])
            self.assertGreaterEqual(len(c["mathematical_obstacles"]), 5)

    def test_bitvm3_whir_verifier_and_study(self) -> None:
        study = build_bitvm3_whir_resource_study()
        self.assertEqual(len(study["architectures"]), 4)
        self.assertTrue(study["synthetic_controls"]["disprove_hash_lock_verified"])
        self.assertTrue(study["synthetic_controls"]["honest_settlement_outcome"]["legitimate_completion"])
        self.assertTrue(study["synthetic_controls"]["recovery_settlement_outcome"]["policy_conformed"])
        self.assertTrue(study["synthetic_controls"]["diverted_negative_control"]["unauthorized_release"])
        self.assertFalse(study["synthetic_controls"]["censored_honest_control"]["legitimate_completion"])
        self.assertFalse(study["synthetic_controls"]["censored_honest_control"]["unauthorized_release"])

        g16 = Groth16BitVM2Comparator()
        whir = WHIRGarbledBitVM3Verifier()
        self.assertFalse(g16.post_quantum_sound)
        self.assertTrue(whir.post_quantum_sound)

        # Real pinned Spartan-WHIR verifier receipt audit (EspressoVM-10 + EspressoVM-11 streaming)
        pinned_whir = PinnedSpartanWhirVerifier()
        w_ok, w_errs, w_rec = pinned_whir.load_and_audit_receipt()
        self.assertTrue(w_ok, w_errs)
        self.assertEqual(w_rec["control_direct_sparse"]["dynamic_input_statement_digest"]["nonfree_gates"], 52006551)
        self.assertEqual(w_rec["control_direct_sparse"]["adversarial_mutations"]["circuit_rejected"], 18)
        self.assertEqual(w_rec["multiround_with_pow"]["execute_mode"]["nonfree_gates"], 224662387)
        self.assertEqual(w_rec["multiround_with_pow"]["adversarial_mutations"]["circuit_rejected"], 7)

        ms_ok, ms_errs, ms_rec = pinned_whir.load_and_audit_multiround_streaming_receipt()
        self.assertTrue(ms_ok, ms_errs)
        hon = ms_rec["streaming_garble_and_evaluate"]["honest_dynamic_statement_bound"]
        self.assertTrue(hon["accepted"])
        self.assertEqual(hon["garbled_ciphertexts_exact"], 225126203)
        self.assertEqual(hon["ciphertext_traffic_bytes"], 3602019248)
        self.assertTrue(ms_rec["streaming_garble_and_evaluate"]["wrong_statement_digest_binding_negative_control"]["rejected_with_garbled_reject_label"])
        self.assertTrue(ms_rec["streaming_garble_and_evaluate"]["mutated_round0_opening_negative_control"]["rejected_with_garbled_reject_label"])
        self.assertFalse(ms_rec["scope_separation"]["grants_onchain_custody_certificate"])

        if pinned_whir.streaming_perf_v2_path.is_file():
            v2_ok, v2_errs, v2_rec = pinned_whir.load_and_audit_streaming_perf_v2_receipt()
            self.assertTrue(v2_ok, v2_errs)
            self.assertTrue(v2_rec["matched_honest_vs_rejected_runs"]["data_oblivious_ciphertext_parity"])
            self.assertFalse(v2_rec["scope_separation"]["grants_onchain_custody_certificate"])

        if pinned_whir.operational_scheduling_v3_path.is_file():
            v3_ok, v3_errs, v3_rec = pinned_whir.load_and_audit_operational_scheduling_v3_receipt()
            self.assertTrue(v3_ok, v3_errs)
            self.assertTrue(v3_rec["matched_64mib_streaming_runs"]["data_oblivious_ciphertext_parity"])
            self.assertFalse(v3_rec["scope_separation"]["grants_onchain_custody_certificate"])

        if pinned_whir.throughput_scaling_v4_path.is_file():
            v4_ok, v4_errs, v4_rec = pinned_whir.load_and_audit_throughput_scaling_v4_receipt()
            self.assertTrue(v4_ok, v4_errs)
            self.assertEqual([r["batch_size_K"] for r in v4_rec["batch_scaling_K_1_2_4_8_16_32"]], [1, 2, 4, 8, 16, 32])
            self.assertFalse(v4_rec["scope_boundary"]["grants_onchain_custody_certificate"])

    def test_espressovm14_pq_sigs_and_live_mldsa44_bft_cluster(self) -> None:
        msg = b"espressovm14-unit-test-pq-msg"
        pk44, sk44 = ml_dsa_44_keygen_from_seed(b"\x11" * 32)
        self.assertEqual(len(pk44), ML_DSA_44_PK_BYTES)
        sig44 = ml_dsa_44_sign(sk44, msg)
        self.assertEqual(len(sig44), ML_DSA_44_SIG_BYTES)
        self.assertTrue(ml_dsa_44_verify(pk44, msg, sig44))
        self.assertFalse(ml_dsa_44_verify(pk44, msg + b"!", sig44))

        pkf, skf = slh_dsa_keygen_from_seed(b"\x01" * 16, b"\x02" * 16, b"\x03" * 16, SLH_DSA_SHA2_128F)
        sigf = slh_dsa_sign(skf, msg, SLH_DSA_SHA2_128F)
        self.assertEqual(len(pkf), 32)
        self.assertEqual(len(sigf), 17088)
        self.assertTrue(slh_dsa_verify(pkf, msg, sigf, SLH_DSA_SHA2_128F))
        self.assertFalse(slh_dsa_verify(pkf, msg + b"!", sigf, SLH_DSA_SHA2_128F))

        # Compact stateful SHRINCS 324B leaf round-trip
        tree = shrincs_stateful_keygen(b"\x04" * 16, b"\x05" * 16)
        sig324, _, _ = shrincs_stateful_sign(b"\x04" * 16, tree, 0, msg)
        self.assertEqual(len(sig324), SHRINCS_STATEFUL_SIG_BYTES)
        ok324, _ = shrincs_stateful_verify(b"\x05" * 16, tree["stateful_root"], msg, sig324)
        self.assertTrue(ok324)
        bad324, _ = shrincs_stateful_verify(b"\x05" * 16, tree["stateful_root"], msg + b"!", sig324)
        self.assertFalse(bad324)

        # Live 4-process ML-DSA-44 N=4, Q=3 smoke cluster
        with tempfile.TemporaryDirectory() as tmp:
            cl = PqMultiProcessBftCluster(
                Path(tmp) / "mldsa44_smoke",
                cluster_id="unit-mldsa44",
                config_epoch=1,
                scheme="ML-DSA-44",
                n_replicas=4,
                quorum_size=3,
                f_byzantine=1,
            )
            try:
                pids = cl.start_all()
                self.assertEqual(len(set(pids.values())), 4)
                res = cl.reserve_bft_quorum(
                    reservation_id="unit-res-1",
                    policy_digest="22" * 32,
                    raw_payload=b"UNIT_MLDSA44_MOCK_PAYLOAD",
                )
                self.assertTrue(res["committed"], res.get("verify_errors"))
                ok_v, errs_v = verify_pq_bft_certificate(
                    res["certificate"],
                    pubkeys_by_id=cl.pubkeys_by_id,
                    expected_scheme="ML-DSA-44",
                    expected_n=4,
                    expected_q=3,
                    expected_f=1,
                )
                self.assertTrue(ok_v, errs_v)
            finally:
                cl.stop_all()

    def test_espressovm14_receipts_lean110_pq_bft_comparator_and_sim(self) -> None:
        # 1. Lean 110-theorem cumulative finality audit
        lean_rec = json.loads((RECEIPTS_DIR / "lean_audit_receipt.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(lean_rec["audited_theorem_count"], 110)
        axiom_blob = "\n".join(lean_rec["axiom_inventory"])
        for thm in (
            "EspressoVM.cumulative_shallow_reorgs_break_per_step_bound",
            "EspressoVM.common_prefix_to_global_reach",
            "EspressoVM.cumulative_reorg_height_lower_bound",
            "EspressoVM.cumulative_reorg_budget_implies_common_prefix",
            "EspressoVM.common_prefix_finality_preserves_principal",
            "EspressoVM.cumulative_reorg_budget_preserves_principal",
            "EspressoVM.common_prefix_strictly_weaker_than_hnoCompoundBelow",
            "EspressoVM.correlated_multi_claim_capacity_ceiling",
            "EspressoVM.correlated_multi_claim_capacity_pigeonhole_starvation",
            "EspressoVM.correlated_reorg_plus_capacity_amplifies_exposure",
            "EspressoVM.audit_global_bounded_reorg_premises_complete",
        ):
            self.assertIn(f"'{thm}'", axiom_blob)

        # 2. GPU hardware gate blocker receipt (never repeats throttled GPU campaign)
        gate = json.loads((RECEIPTS_DIR / "v14_gpu_hardware_gate.json").read_text(encoding="utf-8"))
        self.assertEqual(gate["verdict"], "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU")
        self.assertFalse(gate["throttled_gpu_campaign_repeated"])
        self.assertTrue(gate["redirected_compute_to_cpu_and_formal"])

        # 3. PQ BFT disclosure receipt: verify real ML-DSA-44, SLH-DSA-128f, SLH-DSA-128s certificates
        pq_rec = json.loads((RECEIPTS_DIR / "pq_bft_disclosure_audit.json").read_text(encoding="utf-8"))
        self.assertEqual(pq_rec["schema"], "espressovm-pq-bft-disclosure-audit-v1")
        self.assertTrue(pq_rec["classical_ed25519_dependency_replaced_in_pq_arms"])
        self.assertFalse(pq_rec["hardware_monotonic_storage_probe"]["provides_physical_hardware_assurance"])
        for scheme in ("ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"):
            self.assertTrue(pq_rec["nist_rust_cross_validation"][scheme]["bit_exact_keygen_and_sign_match"])
            arm = pq_rec["arms"][scheme]
            ok4, e4 = verify_pq_bft_certificate(
                arm["N4_Q3_f1"]["sample_verifiable_certificate"],
                pubkeys_by_id=arm["N4_Q3_f1"]["pubkeys_by_id"],
                expected_scheme=scheme,
                expected_n=4,
                expected_q=3,
                expected_f=1,
            )
            self.assertTrue(ok4, f"{scheme} N4 cert: {e4}")
            self.assertTrue(
                verify_pq_equivocation_fraud_proof(
                    arm["N4_Q3_f1"]["f1_equivocation_fraud_proof"],
                    pubkeys_by_id=arm["N4_Q3_f1"]["pubkeys_by_id"],
                    expected_scheme=scheme,
                )
            )
            ok7, e7 = verify_pq_bft_certificate(
                arm["N7_Q5_f2"]["sample_verifiable_certificate"],
                pubkeys_by_id=arm["N7_Q5_f2"]["pubkeys_by_id"],
                expected_scheme=scheme,
                expected_n=7,
                expected_q=5,
                expected_f=2,
            )
            self.assertTrue(ok7, f"{scheme} N7 cert: {e7}")
            ho = arm["epoch1_to_epoch2_handover"]
            self.assertTrue(ho["handover_certificate_verified"])
            if ho.get("handover_certificate"):
                ok_ho, e_ho = verify_pq_handover_certificate(
                    ho["handover_certificate"],
                    old_pubkeys_by_id=arm["N4_Q3_f1"]["pubkeys_by_id"],
                    expected_scheme=scheme,
                    old_n=4,
                    old_q=3,
                )
                self.assertTrue(ok_ho, f"{scheme} handover: {e_ho}")

        # 4. Native PQ isolated-regtest comparator receipt
        cmp_rec = json.loads((RECEIPTS_DIR / "native_pq_comparator_regtest.json").read_text(encoding="utf-8"))
        self.assertEqual(cmp_rec["consensus_status"], SIMULATED_CONSENSUS_TAG)
        self.assertFalse(cmp_rec["active_in_stock_bitcoin_core_31_1"])
        self.assertTrue(cmp_rec["core_31_1_non_activation_probe"]["p2mr_spend_rejected_by_core_31_1_standardness"])
        self.assertTrue(cmp_rec["scenarios"]["1_shrincs_stateful_ctv_payout"]["simulated_softfork_accepted"])
        self.assertTrue(cmp_rec["scenarios"]["2_shrincs_stateless_slh_dsa_128s_fallback"]["simulated_softfork_accepted"])
        self.assertTrue(cmp_rec["scenarios"]["3_permissionless_ctv_disprove_recovery"]["simulated_softfork_accepted"])
        self.assertTrue(cmp_rec["scenarios"]["4_negative_control_frontrunning_destination_tamper"]["simulated_ctv_rejected_destination_tamper"])

        # 5. Deterministic end-to-end settlement simulation parity & safety/completion separation
        sim_disk = json.loads((RECEIPTS_DIR / "end_to_end_settlement_sim.json").read_text(encoding="utf-8"))
        sim_replay = run_end_to_end_settlement_simulation(receipts_dir=RECEIPTS_DIR, trials_per_cell=400)
        self.assertEqual(sim_disk, sim_replay)
        self.assertTrue(sim_disk["safety_and_completion_reported_separately"])
        self.assertFalse(sim_disk["scope_boundary"]["grants_native_pq_certificate_to_reduced_wrappers"])
        self.assertEqual(len(bip119_ctv_template_hash(version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=[(1000, b"\x00\x14" + b"\x11" * 20)])), 32)

    def test_bft_disclosure_authority_and_ed25519(self) -> None:
        self.assertTrue(verify_ed25519_rfc8032_vector())
        bft = run_bft_disclosure_service_audit()
        self.assertEqual(bft["schema"], "espressovm-bft-disclosure-audit-v1")
        self.assertTrue(bft["mock_payloads_only"])
        self.assertFalse(bft["hardware_monotonic_counter_probe"]["provides_physical_hardware_assurance"])
        c4 = bft["quorum_configurations_verified"]["N4_Q3_f1"]
        c7 = bft["quorum_configurations_verified"]["N7_Q5_f2"]
        mr = bft["membership_reconfiguration_epoch1_to_epoch2"]
        self.assertEqual(c4["distinct_os_pids"], 4)
        self.assertTrue(c4["certificate_independently_verified"])
        self.assertTrue(c4["tampered_policy_rejected"])
        self.assertTrue(c4["duplicate_vote_rejected"])
        self.assertTrue(c4["survives_f1_sigkill_crash_availability"])
        self.assertTrue(c4["exact_byte_recovery_after_f1_crash"])
        self.assertTrue(c4["f1_byzantine_equivocation_blocked"])
        self.assertTrue(c4["f1_equivocation_fraud_proof_verified"])
        self.assertTrue(c4["simulated_nv_counter_detected_disk_rollback"])
        self.assertTrue(c4["negative_control_2_byzantine_breaks_n4_q3"])
        ok4, errs4 = verify_bft_reservation_certificate(
            c4["sample_verifiable_certificate"],
            pubkeys_by_id=c4["pubkeys_by_id"],
            expected_n=4,
            expected_q=3,
            expected_f=1,
        )
        self.assertTrue(ok4, errs4)
        self.assertTrue(verify_equivocation_fraud_proof(c4["f1_equivocation_fraud_proof"], pubkeys_by_id=c4["pubkeys_by_id"]))
        self.assertEqual(c7["distinct_os_pids"], 7)
        self.assertTrue(c7["certificate_independently_verified"])
        self.assertTrue(c7["survives_f2_simultaneous_sigkill_crashes"])
        self.assertTrue(c7["exact_byte_recovery_after_f2_crashes"])
        self.assertTrue(c7["f2_simultaneous_byzantine_equivocation_blocked"])
        self.assertTrue(c7["unavailable_under_3_faults_preserving_safety"])
        ok_ho, errs_ho = verify_handover_certificate(
            mr["handover_certificate"], old_pubkeys_by_id=c4["pubkeys_by_id"], old_n=4, old_q=3
        )
        self.assertTrue(ok_ho, errs_ho)
        self.assertTrue(mr["epoch2_exact_byte_import_committed"])
        self.assertTrue(mr["epoch2_conflicting_spend_rejected"])
        sep = bft["three_way_evidence_separation"]
        self.assertFalse(sep["abstract_bft_quorum_arithmetic"]["sufficient_for_complete_bft_security"])
        self.assertFalse(sep["monotonic_storage_interface_assurance"]["provides_physical_hardware_assurance"])
        self.assertFalse(sep["distributed_protocol_implementation_evidence"]["complete_asynchronous_bft_smr_consensus_claimed"])

    def test_kaplan_meier_unidentified_beyond_followup(self) -> None:
        # 2/30 confirmed (18.7s, 28.3s), 28 censored at 30s -> KM p50 UNIDENTIFIED, S(45s) UNIDENTIFIED
        obs = [(18.7, True), (28.3, True)] + [(30.0, False)] * 28
        km = _kaplan_meier_cohort_analysis(
            obs,
            observed_followup_max_s=30.0,
            preregistered_deadlines=[10, 20, 30],
            beyond_followup_probes=[45, 60],
        )
        self.assertEqual(km["survival_within_followup"]["30"]["status"], "IDENTIFIED")
        self.assertAlmostEqual(km["survival_within_followup"]["30"]["value"], 0.9333, places=4)
        self.assertEqual(km["survival_outside_followup"]["45"]["status"], "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP")
        self.assertIsNone(km["survival_outside_followup"]["45"]["value"])
        self.assertEqual(km["kaplan_meier_cohort_quantiles_seconds"]["p50"]["status"], "UNIDENTIFIED_BEYOND_FOLLOWUP")
        self.assertIsNone(km["kaplan_meier_cohort_quantiles_seconds"]["p50"]["value"])

    def test_architecture_comparison_and_espressovm13_receipts(self) -> None:
        comp = build_architecture_comparison(watcher_count=3)
        self.assertEqual(comp["schema"], "espressovm-architecture-comparison-v5")
        self.assertEqual(len(comp["architectures"]), 6)
        self.assertTrue(comp["stock_espressovm_vs_native_pq_bitvm_quantified_v15"]["stock_core_and_experimental_consensus_strictly_separate"])
        self.assertEqual(len(comp["proposed_native_pq_remaining_cryptographic_assumptions"]["assumptions"]), 5)
        self.assertFalse(comp["proposed_native_pq_remaining_cryptographic_assumptions"]["active_in_stock_bitcoin_core_31_1"])
        self.assertTrue(comp["scope_restriction_to_modeled_architectures"]["restricted_to_modeled_architectures_only"])
        self.assertTrue(comp["scope_restriction_to_modeled_architectures"]["avoids_universal_stock_consensus_impossibility_claims"])
        self.assertFalse(comp["stock_consensus_limits"]["taproot_keypath_quantum_safe"])
        self.assertTrue(comp["summary_findings"]["in_script_multi_watcher_p2wsh_infeasible"])
        self.assertTrue(comp["summary_findings"]["segregated_recovery_still_requires_covenant_or_trusted_relay"])
        self.assertTrue(comp["summary_findings"]["minimal_keyless_covenant_comparator_kept_separate_architecture"])
        self.assertTrue(comp["summary_findings"]["inclusion_and_finality_assumptions_required_in_both_stock_and_softfork"])
        self.assertFalse(comp["summary_findings"]["stock_consensus_permissionless_pq_slashing_achieved_in_modeled_designs"])
        env_cmp = comp["conditional_safety_envelope_comparison"]
        self.assertTrue(env_cmp["softfork_kept_strictly_separate_comparator"])
        self.assertTrue(env_cmp["transaction_inclusion_assumptions_accounted_in_both_architectures"])
        epist = comp["epistemic_provenance_classification"]
        self.assertGreaterEqual(len(epist["follows_from_checked_lean_proofs"]), 4)
        self.assertGreaterEqual(len(epist["depends_on_architectural_or_empirical_model"]), 5)
        self.assertGreaterEqual(len(epist["remains_conjectural_or_unproved"]), 5)

        sim_audit = json.loads((RECEIPTS_DIR / "simulation_audit_receipt.json").read_text(encoding="utf-8"))
        self.assertTrue(sim_audit["conclusions"]["zero_algorithmic_discrepancy_between_sim_kept_and_upstream"])
        self.assertTrue(sim_audit["conclusions"]["exhaustive_best1_yields_zero_recovery_over_first_fit_best0"])
        self.assertTrue(sim_audit["conclusions"]["all_sampling_differences_within_binomial_variance"])

        lean_rec = json.loads((RECEIPTS_DIR / "lean_audit_receipt.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(lean_rec["audited_theorem_count"], 99)
        self.assertEqual(lean_rec["sorry_tokens_found"], 0)
        self.assertEqual(lean_rec["custom_axioms_found"], 0)
        self.assertFalse(lean_rec["sorryAx_detected"])
        axiom_blob = "\n".join(lean_rec["axiom_inventory"])
        for req_thm in (
            "EspressoVM.smallstep_conditional_settlement_safety",
            "EspressoVM.smallstep_regtest_260000_sat_censorship_trace",
            "EspressoVM.multi_step_isolates_other_claims",
            "EspressoVM.multi_claim_isolation_censored_a_safe_b",
            "EspressoVM.global_k_final_survives_bounded_reorg",
            "EspressoVM.global_bounded_reorg_finality_preserves_principal",
            "EspressoVM.global_unbounded_reorg_breaks_k_finality",
            "EspressoVM.global_regtest_260000_sat_censorship_preserved",
            "EspressoVM.global_policy_safety_remains_isolated_under_shared_chain",
            "EspressoVM.global_correlated_reorg_couples_multi_claim_eviction",
            "EspressoVM.global_shared_capacity_couples_concurrent_liveness",
            "EspressoVM.bft_quorum_intersection_honest",
            "EspressoVM.bft_quorum_safety_under_equivocation",
            "EspressoVM.bft_availability_under_f_faults",
            "EspressoVM.bft_configurations_n4_q3_and_n7_q5",
            "EspressoVM.bft_cft_n3_q2_broken_by_one_equivocator",
            "EspressoVM.bft_n4_q3_broken_by_two_equivocators",
            "EspressoVM.bft_reconfiguration_epoch_safety",
        ):
            self.assertIn(f"'{req_thm}'", axiom_blob)

        rep_svc = json.loads((RECEIPTS_DIR / "replicated_service_audit.json").read_text(encoding="utf-8"))
        self.assertEqual(rep_svc["schema"], "espressovm-multiprocess-disclosure-service-v1")
        self.assertTrue(rep_svc["operational_scenarios"]["negative_control_software_only_blind_rollback_limit"]["matches_lean_theorem_rollback_violates_replicated_consistency"])

        bft_rec = json.loads((RECEIPTS_DIR / "bft_disclosure_audit.json").read_text(encoding="utf-8"))
        self.assertEqual(bft_rec["schema"], "espressovm-bft-disclosure-audit-v1")
        self.assertTrue(bft_rec["quorum_configurations_verified"]["N4_Q3_f1"]["certificate_independently_verified"])
        self.assertTrue(bft_rec["quorum_configurations_verified"]["N7_Q5_f2"]["certificate_independently_verified"])

        prereg = json.loads((RECEIPTS_DIR / "liveness_v3_preregistration.json").read_text(encoding="utf-8"))
        self.assertEqual(prereg["schema"], "espressovm-liveness-v3-preregistration-v1")
        self.assertEqual(prereg["sample_size_justification"]["min_all_success_n_for_two_sided_95_clopper_pearson_lb_gt_0_95"], 72)

        prereg4 = json.loads((RECEIPTS_DIR / "liveness_v4_preregistration.json").read_text(encoding="utf-8"))
        self.assertEqual(prereg4["schema"], "espressovm-liveness-v4-preregistration-v1")

        wrap_ref = json.loads((RECEIPTS_DIR / "core31_wrapper_refinement.json").read_text(encoding="utf-8"))
        self.assertEqual(wrap_ref["summary"]["total_wrapper_controls"], 19)
        self.assertEqual(wrap_ref["summary"]["positive_full_size_wrapper_spends_confirmed"], 10)
        self.assertEqual(wrap_ref["summary"]["negative_controls_rejected_by_core"], 8)
        self.assertTrue(wrap_ref["summary"]["policy_vs_consensus_minimalif_divergence_observed"])
        self.assertEqual(wrap_ref["summary"]["unexpected_outcomes"], 0)

        live_rec = json.loads((RECEIPTS_DIR / "core31_liveness_campaign.json").read_text(encoding="utf-8"))
        self.assertEqual(live_rec["summary"]["total_trials"], 20)
        self.assertEqual(live_rec["summary"]["published_standalone_confirmed"], 9)
        self.assertEqual(live_rec["summary"]["reduced_wrapper_confirmed"], 4)
        self.assertEqual(live_rec["summary"]["measured_deadline_failures"], 5)
        self.assertEqual(live_rec["summary"]["censored_runs_recorded"], 2)
        self.assertTrue(live_rec["summary"]["censored_custody_loss_demonstrated"])
        self.assertEqual(live_rec["cryptographic_qualification"], "UNVERIFIED")

        live_v2 = json.loads((RECEIPTS_DIR / "core31_liveness_v2.json").read_text(encoding="utf-8"))
        self.assertEqual(live_v2["summary"]["total_trials"], 15)
        self.assertEqual(live_v2["summary"]["anchors_confirmed"], 2)
        self.assertEqual(live_v2["summary"]["reduced_422_n74_L80eq_confirmed"], 3)
        self.assertEqual(live_v2["summary"]["reduced_224_n74_L79eq_confirmed"], 4)
        self.assertEqual(live_v2["summary"]["total_right_censored_deadline_trials"], 4)
        self.assertEqual(live_v2["cryptographic_qualification"], "UNVERIFIED")

        live_v3_path = RECEIPTS_DIR / "core31_liveness_v3.json"
        if live_v3_path.is_file():
            live_v3 = json.loads(live_v3_path.read_text(encoding="utf-8"))
            self.assertEqual(live_v3["schema"], "espressovm-core31-liveness-v3")
            self.assertEqual(live_v3["summary"]["reduced_224_n74_L79eq_trials"], 30)
            self.assertEqual(live_v3["summary"]["reduced_422_n74_L80eq_trials"], 30)
            self.assertTrue(live_v3["summary"]["all_confirmed_trials_authenticated_by_multiprocess_disclosure"])
            self.assertEqual(live_v3["cryptographic_qualification"], "UNVERIFIED")

    def test_bundle_integrity_and_manifests(self) -> None:
        inv = json.loads((MANIFESTS_DIR / "imported_inventory.json").read_text(encoding="utf-8"))
        self.assertEqual(inv["file_count"], 44)
        bundle = build_evidence_bundle(producer_commit="test-sha")
        ok, errs = verify_evidence_bundle(bundle)
        self.assertTrue(ok, errs)
        tampered = json.loads(json.dumps(bundle))
        tampered["producer_commit"] = "tampered"
        t_ok, t_errs = verify_evidence_bundle(tampered)
        self.assertFalse(t_ok)
        self.assertIn("bundle_content_sha256_mismatch", t_errs)

    def test_cli_offline_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            self.assertEqual(cli_main(["account", "--out", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["frontier_feasible_total"], 616)
            self.assertEqual(cli_main(["qualify", "--out", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["summary"]["unverified_count"], 6)
            self.assertEqual(cli_main(["architectures", "--out", str(out)]), 0)
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["architectures"]), 6)
            self.assertEqual(cli_main(["replicated-disclosure", "--out", str(out)]), 0)
            self.assertTrue(json.loads(out.read_text(encoding="utf-8"))["separated_obligations"]["consistency_and_availability_are_distinct"])
            self.assertEqual(cli_main(["batch-dlc", "--out", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["batch_sizes_K"], [32, 128, 512, 2048, 8192])

    def test_espressovm15_lean125_consensus_rust_bft_whir_accel_and_batch_dlc(self) -> None:
        # 1. Lean 125-theorem BatchedSettlement + Stateful PQ Signature audit
        lean_rec = json.loads((RECEIPTS_DIR / "lean_audit_receipt.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(lean_rec["audited_theorem_count"], 125)
        self.assertEqual(lean_rec["sorry_tokens_found"], 0)
        self.assertEqual(lean_rec["custom_axioms_found"], 0)
        self.assertFalse(lean_rec["sorryAx_detected"])
        axiom_blob = "\n".join(lean_rec["axiom_inventory"])
        for thm in (
            "EspressoVM.batch_conservation_of_value",
            "EspressoVM.batch_net_payout_le_escrow",
            "EspressoVM.batch_trade_isolation_under_update",
            "EspressoVM.batch_dispute_on_trade_i_preserves_trade_j_conservation",
            "EspressoVM.aggregate_proof_binds_every_trade",
            "EspressoVM.single_trade_tamper_invalidates_aggregate_root",
            "EspressoVM.batch_single_tx_beats_per_trade_capacity_starvation",
            "EspressoVM.batch_cumulative_reorg_budget_preserves_all_trades",
            "EspressoVM.batch_reorg_eviction_requires_one_reinclusion_slot",
            "EspressoVM.atomic_reservation_preserves_invariant",
            "EspressoVM.stateful_trace_no_leaf_reuse",
            "EspressoVM.epoch_handover_preserves_counter_floor",
            "EspressoVM.rollback_permits_stateful_leaf_reuse",
            "EspressoVM.exhaustion_triggers_stateless_fallback_without_leaf_reuse",
            "EspressoVM.rust_and_python_mldsa_quorum_bounds_invariant",
        ):
            self.assertIn(f"'{thm}'", axiom_blob)

        # 2. v15 GPU hardware gate (never repeats throttled GPU campaign)
        gate15 = json.loads((RECEIPTS_DIR / "v15_gpu_hardware_gate.json").read_text(encoding="utf-8"))
        self.assertEqual(gate15["verdict"], "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU")
        self.assertFalse(gate15["throttled_gpu_campaign_repeated"])

        # 3. Experimental isolated native PQ consensus prototype (offline replay + committed stock Core 31.1 control)
        exp_live = run_experimental_pq_consensus_audit(run_stock_core_control=False)
        exp_sc = exp_live["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]
        self.assertTrue(exp_sc["1_positive_shrincs_stateful_ctv"]["accepted"])
        self.assertEqual(exp_sc["1_positive_shrincs_stateful_ctv"]["vbytes"], 207)
        self.assertTrue(exp_sc["2_negative_ctv_destination_tamper"]["tamper_rejected"])
        self.assertTrue(exp_sc["3_positive_txhash_dynamic_cpfp_fee_bump"]["accepted"])
        self.assertTrue(exp_sc["3_positive_txhash_dynamic_cpfp_fee_bump"]["outputs_locked_tamper_rejected"])
        self.assertTrue(exp_sc["4_stateful_16_leaf_lifecycle_and_anti_reuse"]["all_16_leaves_executed_and_mined"])
        self.assertTrue(exp_sc["4_stateful_16_leaf_lifecycle_and_anti_reuse"]["rolled_back_leaf_reuse_blocked"])
        self.assertTrue(exp_sc["4_stateful_16_leaf_lifecycle_and_anti_reuse"]["exhausted_17th_stateful_blocked"])
        self.assertTrue(exp_sc["5_stateless_slh_dsa_128s_recovery_after_exhaustion"]["accepted"])
        self.assertTrue(exp_sc["6_permissionless_disprove_and_csv_enforcement"]["premature_csv_rejected"])
        self.assertTrue(exp_sc["6_permissionless_disprove_and_csv_enforcement"]["permissionless_disprove_accepted"])
        self.assertTrue(exp_sc["6_permissionless_disprove_and_csv_enforcement"]["matured_honest_csv_accepted"])

        exp_disk = json.loads((RECEIPTS_DIR / "experimental_pq_consensus_audit.json").read_text(encoding="utf-8"))
        self.assertFalse(exp_disk["evidence_separation"]["active_in_stock_bitcoin_core_31_1"])
        self.assertTrue(exp_disk["evidence_separation"]["stock_core_and_experimental_evidence_kept_strictly_separate"])
        self.assertFalse(exp_disk["evidence_separation"]["stateful_counter_provides_physical_hardware_assurance"])
        self.assertFalse(exp_disk["stock_bitcoin_core_31_1_control"]["p2mr_v2_experimental_spend_accepted_by_core_31_1"])

        # 4. Rust ML-DSA-44 BFT benchmark cross-verified in pure Python
        rust_bft = json.loads((RECEIPTS_DIR / "rust_mldsa_bft_benchmark.json").read_text(encoding="utf-8"))
        self.assertEqual(rust_bft["schema"], "espressovm-rust-mldsa-bft-benchmark-v1")
        self.assertFalse(rust_bft["implementation"]["provides_physical_hardware_assurance"])
        self.assertTrue(rust_bft["implementation"]["atomic_presign_counter_enforced"])
        self.assertGreater(rust_bft["rust_vs_python_speedup"]["n4_commit_speedup_factor"], 3.0)
        self.assertGreater(rust_bft["rust_vs_python_speedup"]["q3_verify_speedup_factor"], 20.0)
        ok_r4, e_r4 = verify_pq_bft_certificate(
            rust_bft["N4_Q3_f1"]["sample_verifiable_certificate"],
            pubkeys_by_id=rust_bft["N4_Q3_f1"]["pubkeys_by_id"],
            expected_scheme="ML-DSA-44",
            expected_n=4,
            expected_q=3,
            expected_f=1,
        )
        self.assertTrue(ok_r4, e_r4)
        ok_r7, e_r7 = verify_pq_bft_certificate(
            rust_bft["N7_Q5_f2"]["sample_verifiable_certificate"],
            pubkeys_by_id=rust_bft["N7_Q5_f2"]["pubkeys_by_id"],
            expected_scheme="ML-DSA-44",
            expected_n=7,
            expected_q=5,
            expected_f=2,
        )
        self.assertTrue(ok_r7, e_r7)
        ok_rho, e_rho = verify_pq_handover_certificate(
            rust_bft["epoch1_to_epoch2_handover"]["handover_certificate"],
            old_pubkeys_by_id=rust_bft["N4_Q3_f1"]["pubkeys_by_id"],
            expected_scheme="ML-DSA-44",
            old_n=4,
            old_q=3,
        )
        self.assertTrue(ok_rho, e_rho)

        # 5. WHIR AES-NI + Zero-Alloc Ring + MultiGarble<4> acceleration v5 receipt
        pv = PinnedSpartanWhirVerifier()
        v5_ok, v5_errs, v5_rec = pv.load_and_audit_acceleration_v5_receipt()
        self.assertTrue(v5_ok, v5_errs)
        self.assertTrue(v5_rec["compiled_simd_features"]["aes_ni"])
        self.assertGreater(v5_rec["acceleration_summary"]["best_accelerated_claims_per_min"], 8.0)
        self.assertTrue(v5_rec["acceleration_summary"]["independent_garbling_domains_preserved_everywhere"])
        self.assertFalse(v5_rec["scope_boundary"]["grants_onchain_custody_certificate"])

        # 6. Deterministic Batch DLC settlement parity (SatsHedgeZero & Lightninger K=32..8192)
        dlc_disk = json.loads((RECEIPTS_DIR / "batch_dlc_settlement.json").read_text(encoding="utf-8"))
        dlc_replay = build_batch_dlc_settlement_report(receipts_dir=RECEIPTS_DIR)
        self.assertEqual(dlc_disk, dlc_replay)
        self.assertEqual(dlc_disk["batch_sizes_K"], [32, 128, 512, 2048, 8192])
        self.assertTrue(dlc_disk["formal_invariant_replay_summary"]["all_batches_exact_value_conservation_holds"])
        self.assertTrue(dlc_disk["formal_invariant_replay_summary"]["all_batches_single_trade_tamper_invalidates_root"])
        self.assertTrue(dlc_disk["formal_invariant_replay_summary"]["all_batches_per_trade_isolation_preserved"])
        self.assertEqual(dlc_disk["formal_invariant_replay_summary"]["total_synthetic_trades_verified"], 21824)

        # 7. Preregistered 80W thermal-guarded RTX 5080 Laptop GPU liveness-v5 n=72 campaign
        prereg5 = json.loads((RECEIPTS_DIR / "liveness_v5_preregistration.json").read_text(encoding="utf-8"))
        live5 = json.loads((RECEIPTS_DIR / "core31_liveness_v5_80w_gpu.json").read_text(encoding="utf-8"))
        self.assertEqual(prereg5["schema"], "espressovm-liveness-v5-preregistration-v1")
        self.assertEqual(live5["schema"], "espressovm-core31-liveness-v5-80w-gpu")
        self.assertEqual(live5["cryptographic_qualification"], "UNVERIFIED")
        self.assertEqual(live5["hardware_gate"]["verdict"], "EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED")
        self.assertTrue(live5["hardware_gate"]["gate_passed_exclusive_unthrottled_gpu"])
        self.assertEqual(live5["hardware_gate"]["pre_launch_competing_compute_app_count"], 0)
        self.assertGreaterEqual(live5["hardware_gate"]["published_L80_control_gpu_rate_m_per_s"], 500.0)
        self.assertEqual(live5["hardware_envelope"]["operator_power_cap_w"], 80.0)
        self.assertFalse(live5["hardware_envelope"]["provides_physical_hardware_monotonic_assurance"])
        self.assertEqual(live5["summary"]["total_trials"], 154)
        self.assertEqual(live5["summary"]["total_confirmed"], 124)
        self.assertEqual(live5["summary"]["total_right_censored"], 30)
        self.assertTrue(live5["summary"]["all_confirmed_authenticated_by_mldsa44_bft"])
        self.assertFalse(live5["summary"]["reduced_224_n74_exceeds_95pct_lb_at_120s"])
        self.assertFalse(live5["summary"]["reduced_422_n74_exceeds_95pct_lb_at_120s"])
        self.assertEqual(len(live5["trials"]), 154)

        c_pub = live5["cohorts"]["published_L80_422_n113_gpu_80w_control"]
        c_224 = live5["cohorts"]["reduced_224_n74_L79eq_gpu_80w_n72"]
        c_422 = live5["cohorts"]["reduced_422_n74_L80eq_gpu_80w_n72"]
        self.assertEqual((c_pub["confirmed_k"], c_pub["trials_n"]), (10, 10))
        self.assertEqual((c_224["confirmed_k"], c_224["trials_n"]), (71, 72))
        self.assertEqual(c_224["exact_clopper_pearson_95_ci"], [0.925, 0.9996])
        self.assertEqual((c_422["confirmed_k"], c_422["trials_n"]), (43, 72))
        self.assertEqual(c_422["exact_clopper_pearson_95_ci"], [0.475, 0.7112])

        # Verify survival unidentified outside observed follow-up and KM p75/p90/p95 unidentified on 422 n=74
        for cname in ("reduced_224_n74_L79eq_gpu_80w_n72", "reduced_422_n74_L80eq_gpu_80w_n72"):
            km = live5["cohorts"][cname]["kaplan_meier_cohort_analysis"]
            for probe in ("180", "300"):
                self.assertEqual(km["survival_outside_followup"][probe]["status"], "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP")
                self.assertIsNone(km["survival_outside_followup"][probe]["value"])
        km422 = c_422["kaplan_meier_cohort_analysis"]["kaplan_meier_cohort_quantiles_seconds"]
        for qk in ("p75", "p90", "p95"):
            self.assertEqual(km422[qk]["status"], "UNIDENTIFIED_BEYOND_FOLLOWUP")
            self.assertIsNone(km422[qk]["value"])
        self.assertGreater(km422["p50"]["value"], c_422["success_only_latency_summary_seconds"]["signing_p50"] * 3.0)

        # Verify stage-sum identity on every confirmed trial and P8 thermal-latch attribution on censored trials
        confirmed_seen = 0
        p8_censored_by_cohort = {"reduced_224_n74_L79eq_gpu_80w_n72": 0, "reduced_422_n74_L80eq_gpu_80w_n72": 0}
        for t in live5["trials"]:
            if t["status"] == "CONFIRMED":
                confirmed_seen += 1
                self.assertTrue(t["mldsa44_bft_quorum_authenticated"])
                self.assertTrue(t["core_block_confirmed"])
                st = t["stages_seconds"]
                stage_sum = (
                    st["mldsa44_bft_n4_q3_disclosure_authorization"]
                    + st["signing_search"]
                    + st["tx_preparation"]
                    + st["core31_inclusion"]
                )
                self.assertAlmostEqual(stage_sum, st["complete_settlement_ex_offchain_proof"], delta=0.0005)
            else:
                self.assertEqual(t["status"], "RIGHT_CENSORED_DEADLINE")
                self.assertTrue(t["right_censored"])
                if (
                    t["contention_pre"].get("gpu_pstate") == "P8"
                    or t["contention_post"].get("gpu_pstate") == "P8"
                ):
                    p8_censored_by_cohort[t["cohort"]] += 1
        self.assertEqual(confirmed_seen, 124)
        self.assertEqual(p8_censored_by_cohort["reduced_224_n74_L79eq_gpu_80w_n72"], 1)
        self.assertEqual(p8_censored_by_cohort["reduced_422_n74_L80eq_gpu_80w_n72"], 29)

    def test_espressovm16_thermal_recursive_whir_batched_consensus_and_lean140(self) -> None:
        # 1. Lean 4.19.0 140-theorem audit including CorrelatedThermalBatch.lean
        lean = json.loads((RECEIPTS_DIR / "lean_audit_receipt.json").read_text(encoding="utf-8"))
        self.assertTrue(lean["lake_build_ok"])
        self.assertGreaterEqual(lean["audited_theorem_count"], 140)
        self.assertEqual(lean["sorry_tokens_found"], 0)
        self.assertEqual(lean["custom_axioms_found"], 0)
        self.assertFalse(lean["sorryAx_detected"])
        inv_text = "\n".join(lean["axiom_inventory"])
        for thm in (
            "thermal_budget_below_trip_prevents_latch",
            "latch_induces_correlated_failure_run",
            "correlated_run_failure_exceeds_iid_product",
            "campaign_reliability_strictly_bounded_by_per_claim",
            "batch_bilateral_netting_preserves_total_value",
            "recursive_binary_tree_leaf_tamper_invalidates_root",
            "independent_claim_root_prevents_cross_batch_replay",
            "concurrent_batch_isolation_under_correlated_outage",
            "persistent_counter_crash_recovery_prevents_reuse",
            "volatile_crash_rollback_permits_leaf_reuse",
            "stateless_auth_immune_to_storage_rollback",
        ):
            self.assertIn(thm, inv_text)

        # 2. v16 GPU prerequisite gate & deterministic thermal reliability audit
        gate16 = json.loads((RECEIPTS_DIR / "v16_gpu_thermal_gate.json").read_text(encoding="utf-8"))
        self.assertEqual(gate16["schema"], "espressovm-v16-gpu-thermal-gate-v1")
        self.assertFalse(gate16["gate_passed_exclusive_unthrottled_gpu"])
        self.assertFalse(gate16["throttled_gpu_campaign_repeated"])
        self.assertTrue(gate16["firmware_thermal_protections_preserved"])
        self.assertFalse(gate16["privileged_escalation_attempted"])

        th_disk = json.loads((RECEIPTS_DIR / "thermal_reliability_audit.json").read_text(encoding="utf-8"))
        th_replay = build_thermal_reliability_audit(receipts_dir=RECEIPTS_DIR)
        self.assertEqual(th_disk, th_replay)
        self.assertTrue(th_disk["measured_80w_correlated_reliability_qualification"]["all_30_right_censored_trials_retained"])
        self.assertEqual(th_disk["reliability_verdict_summary"]["cryptographic_qualification_unchanged"], "UNVERIFIED")
        self.assertFalse(th_disk["reliability_verdict_summary"]["grants_security_certificate"])
        c422 = th_disk["measured_80w_correlated_reliability_qualification"]["cohorts"]["reduced_422_n74_L80eq_gpu_80w_n72"]
        self.assertGreater(c422["autocorrelation_censored"]["lag_1"], 0.65)
        self.assertLess(c422["effective_sample_size_n_eff"], 25.0)
        self.assertTrue(c422["randomized_order_permutation_test"]["statistically_clustered_alpha_0_01"])

        # 3. Executed Rust recursive WHIR K=32..8,192 receipt (80/100/120-bit measured vs 128-bit projected)
        pv = PinnedSpartanWhirVerifier()
        v6_ok, v6_errs, v6_rec = pv.load_and_audit_recursive_batch_v6_receipt()
        self.assertTrue(v6_ok, v6_errs)
        self.assertTrue(v6_rec["security_parameter_distinction"]["requested_128bit_rejected_with_security_above_maximum"])
        self.assertEqual(v6_rec["security_parameter_distinction"]["measured_security_bits_executed"], [80, 100, 120])
        self.assertEqual(v6_rec["security_parameter_distinction"]["projected_security_bits_not_yet_executable"], [128])
        self.assertFalse(v6_rec["recursion_architecture_honesty_boundary"]["in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes"])
        self.assertFalse(v6_rec["scope_boundary"]["grants_onchain_custody_certificate"])

        # 4. Extended experimental PQ consensus Scenarios 7 & 8 (offline replay + committed Core 31.1 control)
        exp_disk = json.loads((RECEIPTS_DIR / "experimental_pq_consensus_audit.json").read_text(encoding="utf-8"))
        sc7 = exp_disk["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]["7_batched_settlement_stateful_vs_stateless_K32_to_K8192"]
        sc8 = exp_disk["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]["8_persistent_signing_state_crash_recovery_and_concurrent_recovery"]
        self.assertTrue(sc7["pool_root_stateful_shrincs"]["accepted"])
        self.assertTrue(sc7["pool_root_stateless_slh_dsa_128s"]["accepted"])
        self.assertTrue(sc7["pool_root_op_return_tamper_rejected_by_ctv"])
        self.assertTrue(sc8["sqlite_wal_fsync_crash_recovery_prevents_leaf_reuse"])
        self.assertFalse(sc8["provides_physical_hardware_tpm_hsm_assurance"])
        self.assertTrue(sc8["concurrent_4_batch_recovery"]["all_4_concurrent_recoveries_mined"])
        self.assertFalse(exp_disk["stock_bitcoin_core_31_1_control"]["p2mr_v2_experimental_spend_accepted_by_core_31_1"])

        # 5. Batch DLC v16 concurrent recovery & recursive v6 anchor
        dlc_disk = json.loads((RECEIPTS_DIR / "batch_dlc_settlement.json").read_text(encoding="utf-8"))
        self.assertTrue(dlc_disk["executed_recursive_whir_v6_anchor"]["executed_v6_present"])
        self.assertEqual(len(dlc_disk["concurrent_recovery_requirements_K8192"]["satshedgezero"]), 4)
        self.assertTrue(dlc_disk["concurrent_recovery_requirements_K8192"]["lightninger"][-1]["recursive_O1_120bit_fits_50pct_csv_margin"])
        self.assertFalse(dlc_disk["concurrent_recovery_requirements_K8192"]["lightninger"][-1]["unfolded_native_pq_fits_50pct_csv_margin"])


if __name__ == "__main__":
    unittest.main()
