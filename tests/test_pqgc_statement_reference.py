"""Executable owned-data controls for the PQGC-05 reference relation."""
from dataclasses import replace
import hashlib
import unittest

from espressovm.artifact_admission import ArtifactAdmissionError, statement_context_sha256
from espressovm.policy import SettlementPolicy, TransactionCommitment
from espressovm.proof_system import ProofStatement, VerificationVerdict
from espressovm import pqgc_statement_reference as ref

POLICY_SHA = "4bd5674ff5ee056a765bd31074ad612e7e3c9fcbfbbd2ae5bbd5ebf9a3226afe"
ROOT_SHA = "4dfa9eaa7a7d2f7e0c5f647ddb4d1a491f766d39c09ea8dacb946716c031c1de"
CONTEXT_SHA = "75428e90922a9a04c46a477a5efdb016e5dcb04f177c104d8c4dc41dc001c54d"
PUBLIC_SHA = "1e2ad122350d182f9bd426baff7c82dc190ddcb26602c31bc8f79919c1749c3f"
PUBLIC_HEX = (
    "45535051474353544d54763100000000"
    "75428e90922a9a04c46a477a5efdb016"
    "e5dcb04f177c104d8c4dc41dc001c54d"
    "688eef5553fd0251a95eba10c2f230b2"
    "e49fa51bb59bc31b8f65d1ab37a89198"
    "4bd5674ff5ee056a765bd31074ad612e"
    "7e3c9fcbfbbd2ae5bbd5ebf9a3226afe"
    "4dfa9eaa7a7d2f7e0c5f647ddb4d1a49"
    "1f766d39c09ea8dacb946716c031c1de"
    "4dfa9eaa7a7d2f7e0c5f647ddb4d1a49"
    "1f766d39c09ea8dacb946716c031c1de"
    "dc7c0100000000000000000000000000"
)


class StatementReferenceTests(unittest.TestCase):
    def setUp(self):
        self.policy = SettlementPolicy(
            policy_id="pqgc05-owned-policy", funded_outpoint=("11" * 32, 0),
            funded_amount_sats=100_000, funded_script_pubkey_hex="0020" + "aa" * 32,
            honest_beneficiary_spk_hex="0014" + "bb" * 20,
            recovery_beneficiary_spk_hex="0014" + "cc" * 20,
            expected_honest_payout_sats=97_500, expected_recovery_payout_sats=97_000,
            max_fee_sats=3_000, dispute_window_blocks=6)
        self.tx = TransactionCommitment(
            stage="terminal", branch="release", inputs=(self.policy.funded_outpoint,),
            outputs=((97_500, self.policy.honest_beneficiary_spk_hex),),
            csv_delay_blocks=6, committed_script_sha256="aa" * 32,
            policy_digest=self.policy.digest(), tx_bytes_sha256="dd" * 32)
        self.statement = ProofStatement("pqgc05-owned-claim", POLICY_SHA, ROOT_SHA, ROOT_SHA, 97_500)
        self.raw = bytes.fromhex(PUBLIC_HEX)

    def check(self, statement=None, tx=None, policy=None, public=None, **kw):
        return ref.check_reference(
            self.statement if statement is None else statement,
            self.policy if policy is None else policy,
            self.tx if tx is None else tx,
            network=kw.get("network", "regtest"),
            trusted_statement_id=kw.get("trusted_statement_id", self.statement.statement_id),
            trusted_expected_root=kw.get("trusted_expected_root", ROOT_SHA),
            supplied_public_bytes=self.raw if public is None else public)

    def test_golden_encoding_and_scope(self):
        self.assertEqual(self.policy.digest(), POLICY_SHA)
        self.assertEqual(ref.terminal_metadata_root(self.policy, self.tx, self.statement.statement_id, "regtest"), ROOT_SHA)
        self.assertEqual(statement_context_sha256(self.statement, network="regtest"), CONTEXT_SHA)
        self.assertEqual(ref.encode_public_words(self.statement, network="regtest"), self.raw)
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), PUBLIC_SHA)
        words = ref.f128_words(self.raw)
        self.assertEqual(len(words), 12)
        self.assertEqual(words[-1], 97_500)
        self.assertEqual(b"".join(x.to_bytes(16, "little") for x in words), self.raw)
        result = self.check()
        self.assertTrue(result.reference_relation_satisfied)
        self.assertFalse(result.settlement_authorized)
        self.assertEqual(result.security_qualification, "UNVERIFIED")
        self.assertEqual(result.scope, "HOST_REFERENCE_ONLY")
        self.assertNotIsInstance(result, VerificationVerdict)

    def test_every_statement_field_changes_public_words(self):
        for field, value in (("statement_id", "other-owned-claim"), ("policy_digest", "99"*32),
                             ("claimed_state_root_hex", "99"*32), ("expected_state_root_hex", "99"*32),
                             ("payout_amount_sats", 97_501)):
            with self.subTest(field=field):
                changed = replace(self.statement, **{field: value})
                new = ref.encode_public_words(changed, network="regtest")
                self.assertNotEqual(new, self.raw)
                with self.assertRaisesRegex(ref.ContractError, "public_statement_mismatch"):
                    self.check(statement=changed)
                # A fresh encoding must still satisfy the authoritative relation.
                with self.assertRaises(ref.ContractError):
                    self.check(statement=changed, public=new)

    def test_two_wrong_roots_equal_each_other_but_fail_authoritative_anchor(self):
        changed = replace(self.statement, claimed_state_root_hex="77"*32, expected_state_root_hex="77"*32)
        with self.assertRaisesRegex(ref.ContractError, "expected_state_mismatch"):
            self.check(statement=changed, public=ref.encode_public_words(changed, network="regtest"))
        with self.assertRaisesRegex(ref.ContractError, "trusted_root_mismatch"):
            self.check(statement=changed, public=ref.encode_public_words(changed, network="regtest"),
                       trusted_expected_root="77"*32)

    def test_all_public_word_mutations_fail(self):
        for bit in range(len(self.raw)*8):
            altered = bytearray(self.raw)
            altered[bit//8] ^= 1 << (bit%8)
            with self.subTest(bit=bit), self.assertRaises(ref.ContractError):
                self.check(public=bytes(altered))

    def test_network_is_bound(self):
        staging = ref.encode_public_words(self.statement, network="staging")
        self.assertNotEqual(staging, self.raw)
        with self.assertRaisesRegex(ref.ContractError, "public_statement_mismatch"):
            self.check(network="staging")
        with self.assertRaisesRegex(ref.ContractError, "trusted_root_mismatch"):
            self.check(network="staging", public=staging)

    def test_nonconforming_transaction_metadata(self):
        for field, value in (
            ("stage", "holding"), ("branch", "recovery"), ("inputs", (("22"*32, 0),)),
            ("outputs", ((97_501, self.policy.honest_beneficiary_spk_hex),)),
            ("outputs", ((97_500, self.policy.recovery_beneficiary_spk_hex),)),
            ("outputs", ((97_500, self.policy.honest_beneficiary_spk_hex), (1, "51"))),
            ("csv_delay_blocks", 5), ("csv_delay_blocks", True),
            ("policy_digest", "77"*32), ("committed_script_sha256", "zz"*32),
            ("tx_bytes_sha256", "00")):
            with self.subTest(field=field, value=value), self.assertRaises(ref.ContractError):
                self.check(tx=replace(self.tx, **{field: value}))

    def test_valid_but_different_transaction_hash_or_script_needs_new_anchor(self):
        for field in ("committed_script_sha256", "tx_bytes_sha256"):
            changed = replace(self.tx, **{field:"ee"*32})
            with self.subTest(field=field), self.assertRaisesRegex(ref.ContractError, "trusted_root_mismatch"):
                self.check(tx=changed)

    def test_invalid_policy_inputs(self):
        for field,value in (("funded_amount_sats", True), ("max_fee_sats", 1),
                            ("successor_policy_id", "next"), ("dispute_window_blocks", 0),
                            ("funded_outpoint", ("11"*32, True)),
                            ("expected_recovery_payout_sats", 0)):
            with self.subTest(field=field), self.assertRaises(ref.ContractError):
                self.check(policy=replace(self.policy, **{field:value}))

    def test_parser_bounds_and_boolean_amount(self):
        for bad in (self.raw[:-1], self.raw+b"\x00", bytearray(self.raw), b"\x00"*192):
            with self.subTest(length=len(bad)), self.assertRaises(ref.ContractError):
                self.check(public=bad)
        for bad in (True, -1, 2_100_000_000_000_001):
            with self.subTest(amount=bad), self.assertRaises((ArtifactAdmissionError, ref.ContractError)):
                ref.encode_public_words(replace(self.statement, payout_amount_sats=bad), network="regtest")


if __name__ == "__main__":
    unittest.main()
