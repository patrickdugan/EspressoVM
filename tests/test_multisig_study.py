import unittest

from espressovm.multisig_study import count_bitcoin_script_ops, evaluate_multisig_compatibility_matrix
from espressovm.pqsb_interface import build_custody_profile_catalog, inspect_pqsb_authorization_semantics


class MultisigCompatibilityStudyTests(unittest.TestCase):
    def test_op_counter_charges_checkmultisig_keys(self):
        # OP_2 <33B pk1> <33B pk2> <33B pk3> OP_3 OP_CHECKMULTISIG => 1 + 3 = 4 counted ops
        pk = b"\x02" + b"\x11" * 32
        script = bytes([0x52]) + (bytes([33]) + pk) * 3 + bytes([0x53, 0xAE])
        self.assertEqual(len(script), 105)
        self.assertEqual(count_bitcoin_script_ops(script), 4)

    def test_static_matrix_covers_all_four_architecture_classes(self):
        study = evaluate_multisig_compatibility_matrix()
        self.assertEqual(study["schema"], "tl-espresso-multisig-compatibility-study/v1")
        categories = {c["category"] for c in study["candidates"]}
        self.assertEqual(
            categories,
            {
                "conventional_multisig_baseline",
                "inline_participant_plus_espresso",
                "reduced_dual_pool_espressovm_wrapper",
                "separate_custody_and_auth_domains",
            },
        )
        decision = study["custody_decision"]
        self.assertTrue(decision["retain_existing_utxoref_taproot_custody_as_default"])
        self.assertTrue(decision["introduce_opt_in_versioned_espresso_profile_alongside_taproot"])
        self.assertEqual(decision["selected_opt_in_profile_id"], "utxoref_espresso_pqsb_v1")
        qf = study["qualification_flags"]
        self.assertFalse(qf["production_qualified"])
        self.assertFalse(qf["post_quantum_certified"])
        self.assertFalse(qf["covenant_enforced_cross_input_binding"])
        self.assertEqual(qf["security_qualification"], "UNVERIFIED")

    def test_profile_catalog_contains_utxoref_and_shz_profiles(self):
        cat = build_custody_profile_catalog()
        for key in (
            "utxoref_taproot_v2",
            "utxoref_espresso_pqsb_v1",
            "shz_taproot_dlc_p2tr_v0",
            "espresso_reserve_reduced_422_n74",
            "espresso_assertion_reduced_422_n74",
            "espresso_standalone_p2wsh_l64",
            "espresso_standalone_p2wsh_l80",
        ):
            self.assertIn(key, cat)
            self.assertEqual(cat[key].security_qualification, "UNVERIFIED")
        audit = inspect_pqsb_authorization_semantics()
        self.assertFalse(audit["release_qualified"])
        self.assertFalse(audit["multisig_and_taproot_boundary"]["drop_in_compatible_with_utxoref_taproot_quorum"])


if __name__ == "__main__":
    unittest.main()
