"""Regression tests for security audit fixes across EspressoVM modules."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest
from unittest import mock

from espressovm.bft_disclosure import (
    BftReplicaStorage,
    MultiProcessBftCluster,
    SimulatedMonotonicCounterBackend,
    canonical_reservation_digest,
    ed25519_public_key_hex,
    ed25519_sign_hex,
    ed25519_verify_hex,
    handover_signing_bytes,
    replica_vote_signing_bytes,
    verify_bft_reservation_certificate,
    verify_equivocation_fraud_proof,
    verify_handover_certificate,
)
from espressovm.bundle import verify_evidence_bundle
from espressovm.experimental_pq_consensus import (
    DurableStatefulShrincsSigner,
    ExperimentalPQConsensusChain,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKTEMPLATEVERIFY,
    OP_DROP,
    OP_EQUALVERIFY,
    OP_SHA256,
    TxIn,
    TxOut,
    _push,
    parse_segwit_tx,
    serialize_multi_in_segwit_tx,
)
from espressovm.native_pq_comparator import (
    bip119_ctv_template_hash,
    p2mr_leaf_hash,
    shrincs_stateful_keygen,
    shrincs_stateful_sign,
    shrincs_stateful_verify,
)
from espressovm.policy import SettlementPolicy, TransactionCommitment, evaluate_terminal_settlement
from espressovm.pq_bft_disclosure import (
    PhysicalTpmMonotonicCounterBackend,
    PqBftReplicaStore,
    PqMultiProcessBftCluster,
    verify_pq_bft_certificate,
    verify_pq_equivocation_fraud_proof,
    verify_pq_handover_certificate,
)
from espressovm.pq_sigs import SLH_DSA_SHA2_128S, derive_scheme_keypair, scheme_sign_hex, scheme_verify_hex, slh_dsa_keygen_from_seed
from espressovm.replicated_service import (
    MultiProcessDisclosureCluster,
    canonical_evidence_digest,
    sign_replica_evidence,
)
from espressovm.settlement_proof import (
    PQGC05_GOLDEN_CIRCUIT_DIGEST,
    SIGNET_GENESIS_HASH,
    build_shz_settlement_bundle,
    verify_pinned_flock_boundary_receipt,
    verify_pinned_gsv_authority_gym_receipt,
    verify_pinned_native_flock_receipt,
    verify_pinned_signet_causal_dispute_receipt,
    verify_pinned_signet_stark_receipt,
    verify_with_native_flock_binary,
)
from espressovm.testnet4 import verify as verify_testnet4
from espressovm.vaults import (
    EspressoVaultAdapter,
    POLICY_VERSION,
    VaultError,
    VaultStatus,
    build_signet_isolated_staging_config,
    build_signet_readonly_config,
)


def _make_sample_statement_and_receipt():
    stmt, _, _, _, vbin = build_shz_settlement_bundle(
        vault_id="sec-vault-001",
        network="regtest",
        policy_version=POLICY_VERSION,
        custody_profile="espresso_reserve_reduced_422_n74",
        epoch_id="epoch-0001",
        statement_id="shz-espresso-01-sec-epoch-0001",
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
    rcpt = {
        "schema": "shz-espresso-native-flock-receipt/v1",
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
    return stmt, vbin, rcpt


class BftAndReplicatedSecurityTests(unittest.TestCase):
    def test_ed25519_and_pq_strict_hex_rejects_whitespace(self) -> None:
        seed = hashlib.sha256(b"strict-hex-seed").digest()
        pub = ed25519_public_key_hex(seed)
        sig = ed25519_sign_hex(seed, b"hello")
        self.assertTrue(ed25519_verify_hex(pub, b"hello", sig))
        self.assertFalse(ed25519_verify_hex(f" {pub} ", b"hello", sig))
        self.assertFalse(ed25519_verify_hex(pub, b"hello", f"{sig[:64]} {sig[64:]}"))
        self.assertFalse(scheme_verify_hex("Ed25519", pub, b"hello", f"\n{sig}"))

    def test_delimiter_injection_rejected_in_signing_bytes(self) -> None:
        with self.assertRaises(ValueError):
            replica_vote_signing_bytes(
                cluster_id="bad|cluster",
                config_epoch=1,
                replica_id=0,
                reservation_id="r1",
                policy_digest="00" * 32,
                payload_sha256="11" * 32,
                monotonic_counter=1,
                entry_hash="22" * 32,
            )
        with self.assertRaises(ValueError):
            handover_signing_bytes(
                cluster_id="bad|cluster",
                old_epoch=1,
                new_epoch=2,
                new_n=4,
                new_q=3,
                new_f=1,
                new_membership_digest="00" * 32,
                state_root_digest="11" * 32,
            )

    def test_bft_equivocation_rejects_cross_epoch_and_cross_cluster_framing(self) -> None:
        seed = hashlib.sha256(b"honest-replica-seed").digest()
        pub = ed25519_public_key_hex(seed)
        pks = {"0": pub}

        def _make_vote(cluster_id: str, epoch: int, pay_hex: str) -> dict:
            msg = replica_vote_signing_bytes(
                cluster_id=cluster_id,
                config_epoch=epoch,
                replica_id=0,
                reservation_id="claim-1",
                policy_digest="aa" * 32,
                payload_sha256=pay_hex,
                monotonic_counter=1,
                entry_hash="bb" * 32,
            )
            return {
                "cluster_id": cluster_id,
                "config_epoch": epoch,
                "replica_id": 0,
                "reservation_id": "claim-1",
                "policy_digest": "aa" * 32,
                "payload_sha256": pay_hex,
                "monotonic_counter": 1,
                "entry_hash": "bb" * 32,
                "signature_hex": ed25519_sign_hex(seed, msg),
            }

        v_ep1 = _make_vote("cluster-A", 1, "11" * 32)
        v_ep2 = _make_vote("cluster-A", 2, "22" * 32)
        v_clb = _make_vote("cluster-B", 1, "22" * 32)
        v_same = _make_vote("cluster-A", 1, "22" * 32)

        self.assertFalse(verify_equivocation_fraud_proof({"vote_1": v_ep1, "vote_2": v_ep2}, pubkeys_by_id=pks))
        self.assertFalse(verify_equivocation_fraud_proof({"vote_1": v_ep1, "vote_2": v_clb}, pubkeys_by_id=pks))
        self.assertTrue(verify_equivocation_fraud_proof({"vote_1": v_ep1, "vote_2": v_same}, pubkeys_by_id=pks))
        # Malformed inputs fail closed without raising
        self.assertFalse(verify_equivocation_fraud_proof({"vote_1": {}, "vote_2": {}}, pubkeys_by_id=pks))

    def test_handover_verifiers_enforce_monotonic_epoch_and_new_bft_bounds(self) -> None:
        seeds = [hashlib.sha256(f"ho-seed-{i}".encode()).digest() for i in range(4)]
        pks = {str(i): ed25519_public_key_hex(seeds[i]) for i in range(4)}

        def _sign_handover(old_ep: int, new_ep: int, new_n: int, new_q: int, new_f: int) -> dict:
            msg = handover_signing_bytes(
                cluster_id="cl-1",
                old_epoch=old_ep,
                new_epoch=new_ep,
                new_n=new_n,
                new_q=new_q,
                new_f=new_f,
                new_membership_digest="aa" * 32,
                state_root_digest="bb" * 32,
            )
            return {
                "signature_scheme": "Ed25519",
                "cluster_id": "cl-1",
                "old_epoch": old_ep,
                "new_epoch": new_ep,
                "new_n": new_n,
                "new_q": new_q,
                "new_f": new_f,
                "new_membership_digest": "aa" * 32,
                "state_root_digest": "bb" * 32,
                "signatures": [
                    {"replica_id": i, "signature_hex": ed25519_sign_hex(seeds[i], msg)}
                    for i in range(3)
                ],
            }

        # Non-monotonic epoch rollback rejected
        ok_rb, errs_rb = verify_handover_certificate(_sign_handover(2, 2, 4, 3, 1), old_pubkeys_by_id=pks, old_n=4, old_q=3)
        self.assertFalse(ok_rb)
        self.assertIn("non_monotonic_handover_epoch", errs_rb)
        ok_pq_rb, errs_pq_rb = verify_pq_handover_certificate(
            _sign_handover(2, 1, 4, 3, 1), old_pubkeys_by_id=pks, expected_scheme="Ed25519", old_n=4, old_q=3
        )
        self.assertFalse(ok_pq_rb)
        self.assertIn("non_monotonic_handover_epoch", errs_pq_rb)

        # Invalid BFT bounds on new epoch (N=4, Q=2, f=1 violates 2Q > N+f) rejected
        ok_bft, errs_bft = verify_handover_certificate(_sign_handover(1, 2, 4, 2, 1), old_pubkeys_by_id=pks, old_n=4, old_q=3)
        self.assertFalse(ok_bft)
        self.assertIn("new_epoch_quorum_parameters_violate_bft_bounds", errs_bft)
        ok_pq_bft, errs_pq_bft = verify_pq_handover_certificate(
            _sign_handover(1, 2, 4, 2, 1), old_pubkeys_by_id=pks, expected_scheme="Ed25519", old_n=4, old_q=3
        )
        self.assertFalse(ok_pq_bft)
        self.assertIn("new_epoch_quorum_parameters_violate_bft_bounds", errs_pq_bft)

        # Valid handover accepted
        ok_good, _ = verify_handover_certificate(_sign_handover(1, 2, 7, 5, 2), old_pubkeys_by_id=pks, old_n=4, old_q=3)
        self.assertTrue(ok_good)

    def test_pq_bft_cert_rejects_out_of_range_replica_and_bad_reservation_digest(self) -> None:
        seeds = [hashlib.sha256(f"pq-cert-{i}".encode()).digest() for i in range(5)]
        pks = {str(i): ed25519_public_key_hex(seeds[i]) for i in range(5)}
        votes = []
        for rid in (0, 1, 4):  # rid=4 is out of range for expected_n=4!
            msg = replica_vote_signing_bytes(
                cluster_id="cl-pq",
                config_epoch=1,
                replica_id=rid,
                reservation_id="res-1",
                policy_digest="aa" * 32,
                payload_sha256="bb" * 32,
                monotonic_counter=1,
                entry_hash="cc" * 32,
            )
            votes.append({
                "cluster_id": "cl-pq",
                "config_epoch": 1,
                "replica_id": rid,
                "reservation_id": "res-1",
                "policy_digest": "aa" * 32,
                "payload_sha256": "bb" * 32,
                "monotonic_counter": 1,
                "entry_hash": "cc" * 32,
                "signature_hex": ed25519_sign_hex(seeds[rid], msg),
            })
        cert = {
            "signature_scheme": "Ed25519",
            "cluster_id": "cl-pq",
            "config_epoch": 1,
            "reservation_id": "res-1",
            "policy_digest": "aa" * 32,
            "payload_sha256": "bb" * 32,
            "reservation_digest": "ff" * 32,
            "votes": votes,
        }
        ok, errs = verify_pq_bft_certificate(
            cert, pubkeys_by_id=pks, expected_scheme="Ed25519", expected_n=4, expected_q=3, expected_f=1
        )
        self.assertFalse(ok)
        self.assertIn("replica_id_out_of_range:4", errs)
        self.assertIn("reservation_digest_mismatch", errs)

    def test_bft_recover_exact_bytes_blocks_byzantine_payload_poisoning_and_forged_votes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cluster = MultiProcessBftCluster(
                Path(tmp), cluster_id="cl-rec", config_epoch=1, n_replicas=4, quorum_size=3, f_byzantine=1
            )
            cluster.ports = {0: 10000, 1: 10001, 2: 10002, 3: 10003}
            good_raw = b"HONEST_SETTLEMENT_BYTES"
            good_sha = hashlib.sha256(good_raw).hexdigest()
            poison_raw = b"EVIL_BYZANTINE_POISON!!"

            def _signed_vote(r: int, res_id: str = "claim-1", epoch: int = 1) -> dict:
                msg = replica_vote_signing_bytes(
                    cluster_id="cl-rec",
                    config_epoch=epoch,
                    replica_id=r,
                    reservation_id=res_id,
                    policy_digest="aa" * 32,
                    payload_sha256=good_sha,
                    monotonic_counter=1,
                    entry_hash="bb" * 32,
                )
                return {
                    "cluster_id": "cl-rec",
                    "config_epoch": epoch,
                    "replica_id": r,
                    "reservation_id": res_id,
                    "policy_digest": "aa" * 32,
                    "payload_sha256": good_sha,
                    "monotonic_counter": 1,
                    "entry_hash": "bb" * 32,
                    "signature_hex": ed25519_sign_hex(bytes.fromhex(cluster.seeds_hex[r]), msg),
                }

            # Case 1: 2 honest + 1 Byzantine returning valid vote but forged raw_payload_hex LAST!
            responses_poison = {
                10000: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _signed_vote(0)},
                10001: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _signed_vote(1)},
                10002: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": poison_raw.hex(), "vote": _signed_vote(2)},
            }
            with mock.patch("espressovm.bft_disclosure._rpc", side_effect=lambda port, _req, timeout=5.0: responses_poison[port]):
                rec = cluster.recover_exact_bytes("claim-1", reachable_replicas=[0, 1, 2])
            self.assertTrue(rec["recovered"])
            self.assertEqual(bytes.fromhex(rec["raw_payload_hex"]), good_raw)
            self.assertEqual(rec["matching_replicas"], [0, 1])

            # Case 2: All votes forged/unsigned or wrong reservation -> MUST NOT recover
            bad_vote = _signed_vote(0)
            bad_vote["signature_hex"] = "00" * 64
            responses_forged = {
                10000: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": bad_vote},
                10001: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _signed_vote(1, res_id="other-claim")},
                10002: {"ok": True, "found": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _signed_vote(2, epoch=99)},
            }
            with mock.patch("espressovm.bft_disclosure._rpc", side_effect=lambda port, _req, timeout=5.0: responses_forged[port]):
                rec_bad = cluster.recover_exact_bytes("claim-1", reachable_replicas=[0, 1, 2])
            self.assertFalse(rec_bad["recovered"])

    def test_pq_bft_recover_exact_bytes_blocks_poisoning_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cluster = PqMultiProcessBftCluster(
                Path(tmp), cluster_id="cl-pq-rec", config_epoch=1, scheme="Ed25519", n_replicas=4, quorum_size=3, f_byzantine=1
            )
            cluster.ports = {0: 20000, 1: 20001, 2: 20002}
            sks = {}
            for r in range(4):
                pk_hex, sk_hex = derive_scheme_keypair("Ed25519", cluster.seeds[r])
                cluster.pubkeys_by_id[str(r)] = pk_hex
                sks[r] = sk_hex

            good_raw = b"PQ_HONEST_PAYLOAD"
            good_sha = hashlib.sha256(good_raw).hexdigest()
            poison_raw = b"PQ_POISON_PAYLOAD"

            def _vote(r: int, res_id: str = "pq-1", epoch: int = 1) -> dict:
                msg = replica_vote_signing_bytes(
                    cluster_id="cl-pq-rec",
                    config_epoch=epoch,
                    replica_id=r,
                    reservation_id=res_id,
                    policy_digest="aa" * 32,
                    payload_sha256=good_sha,
                    monotonic_counter=1,
                    entry_hash="bb" * 32,
                )
                return {
                    "cluster_id": "cl-pq-rec",
                    "config_epoch": epoch,
                    "replica_id": r,
                    "reservation_id": res_id,
                    "policy_digest": "aa" * 32,
                    "payload_sha256": good_sha,
                    "monotonic_counter": 1,
                    "entry_hash": "bb" * 32,
                    "signature_hex": scheme_sign_hex("Ed25519", sks[r], msg),
                }

            responses = {
                20000: {"ok": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _vote(0)},
                20001: {"ok": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _vote(1)},
                20002: {"ok": True, "payload_sha256": good_sha, "raw_payload_hex": poison_raw.hex(), "vote": _vote(2)},
            }
            with mock.patch("espressovm.pq_bft_disclosure._pq_rpc", side_effect=lambda port, _req: responses[port]):
                rec = cluster.recover_exact_bytes("pq-1", reachable_replicas=[0, 1, 2])
            self.assertTrue(rec["recovered"])
            self.assertEqual(bytes.fromhex(rec["raw_payload_hex"]), good_raw)
            self.assertEqual(rec["matching_replicas"], [0, 1])

            # Cross-reservation / cross-epoch replay rejected
            replayed = {
                20000: {"ok": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _vote(0, res_id="wrong")},
                20001: {"ok": True, "payload_sha256": good_sha, "raw_payload_hex": good_raw.hex(), "vote": _vote(1, epoch=2)},
            }
            with mock.patch("espressovm.pq_bft_disclosure._pq_rpc", side_effect=lambda port, _req: replayed[port]):
                rec_bad = cluster.recover_exact_bytes("pq-1", reachable_replicas=[0, 1])
            self.assertFalse(rec_bad["recovered"])

    def test_replicated_service_recover_and_reserve_verify_bindings_and_csprng_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            c1 = MultiProcessDisclosureCluster(Path(tmp) / "c1")
            c2 = MultiProcessDisclosureCluster(Path(tmp) / "c2")
            self.assertNotEqual(c1._keys[0], c2._keys[0])

            c1._ports = {0: 30000, 1: 30001}
            good_raw = b"CFT_GOOD_BYTES"
            good_sha = hashlib.sha256(good_raw).hexdigest()

            def _make_ev(rid: int, res_id: str, pol_dig: str, pay_sha: str, entry_hash: str) -> dict:
                sig = sign_replica_evidence(
                    c1._keys[rid],
                    replica_id=rid,
                    reservation_id=res_id,
                    policy_digest=pol_dig,
                    payload_sha256=pay_sha,
                    epoch=1,
                    entry_hash=entry_hash,
                )
                return {
                    "replica_id": rid,
                    "reservation_id": res_id,
                    "policy_digest": pol_dig,
                    "payload_sha256": pay_sha,
                    "evidence_digest": canonical_evidence_digest(res_id, pol_dig, pay_sha),
                    "epoch": 1,
                    "entry_hash": entry_hash,
                    "signature_hex": sig,
                }

            ev0 = _make_ev(0, "res-A", "aa" * 32, good_sha, "bb" * 32)
            ev1 = _make_ev(1, "res-A", "aa" * 32, good_sha, "cc" * 32)

            # Tampered raw_payload_hex with valid HMAC evidence MUST fail recovery
            def _fake_rpc_bad_raw(rid: int, req: dict, timeout: float = 5.0) -> dict:
                if req["op"] == "ping":
                    return {"ok": True}
                return {"found": True, "raw_payload_hex": b"TAMPERED".hex(), "evidence": ev0 if rid == 0 else ev1}

            with mock.patch.object(c1, "_rpc", side_effect=_fake_rpc_bad_raw):
                rec = c1.recover_exact_bytes("res-A", allowed_replicas=[0, 1])
            self.assertFalse(rec["recovered"])
            self.assertEqual(rec["reason"], "corrupt_or_unauthenticated_replica_evidence")

            # Evidence signed for different policy_digest MUST fail reserve_quorum
            wrong_pol_ev = _make_ev(0, "res-A", "ff" * 32, good_sha, "bb" * 32)

            def _fake_rpc_wrong_pol(rid: int, req: dict, timeout: float = 5.0) -> dict:
                if req["op"] in ("ping", "check"):
                    return {"ok": True}
                return {"ok": True, "evidence": wrong_pol_ev if rid == 0 else ev1}

            with mock.patch.object(c1, "_rpc", side_effect=_fake_rpc_wrong_pol):
                res = c1.reserve_quorum(reservation_id="res-A", policy_digest="aa" * 32, raw_payload=good_raw, allowed_replicas=[0, 1])
            self.assertFalse(res["committed"])
            self.assertEqual(res["reason"], "invalid_replica_hmac_evidence")

    def test_bidirectional_nv_counter_desync_locks_bft_and_pq_replicas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Ed25519 BftReplicaStorage: DB ahead of NV counter (NV reset to 0)
            bft_dir = Path(tmp) / "bft"
            bft_nv = Path(tmp) / "bft_nv.json"
            seed_hex = hashlib.sha256(b"nv-desync-bft").hexdigest()
            s1 = BftReplicaStorage(
                cluster_id="cl-nv", config_epoch=1, replica_id=0, data_dir=bft_dir, seed_hex=seed_hex, nv_counter_path=bft_nv
            )
            r1 = s1.reserve(reservation_id="r1", policy_digest="aa" * 32, raw_payload_hex=b"abc".hex())
            self.assertTrue(r1["ok"])
            s1.close()
            # Reset NV counter file back to 0 while DB is at 1 (db_c > nv_c)
            bft_nv.unlink()
            s2 = BftReplicaStorage(
                cluster_id="cl-nv", config_epoch=1, replica_id=0, data_dir=bft_dir, seed_hex=seed_hex, nv_counter_path=bft_nv
            )
            self.assertTrue(s2.rollback_detected_on_boot)
            r2 = s2.reserve(reservation_id="r2", policy_digest="aa" * 32, raw_payload_hex=b"def".hex())
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["status"], "rollback_locked")
            s2.close()

            # 2. PQ PqBftReplicaStore: live NV reset behind DB must refuse and NOT skip nv_counter.advance
            pq_dir = Path(tmp) / "pq"
            pq_nv = Path(tmp) / "pq_nv.json"
            pq_store = PqBftReplicaStore(
                cluster_id="cl-pq-nv",
                config_epoch=1,
                replica_id=0,
                scheme="Ed25519",
                data_dir=pq_dir,
                seed_hex=hashlib.sha256(b"nv-desync-pq").hexdigest(),
                nv_counter=SimulatedMonotonicCounterBackend(pq_nv),
            )
            pr1 = pq_store.handle_reserve(reservation_id="r1", policy_digest="aa" * 32, raw_payload_hex=b"abc".hex())
            self.assertTrue(pr1["ok"])
            # Simulate out-of-band NV counter reset behind DB counter
            pq_nv.unlink()
            pq_store.nv_counter = SimulatedMonotonicCounterBackend(pq_nv)
            pr2 = pq_store.handle_reserve(reservation_id="r2", policy_digest="aa" * 32, raw_payload_hex=b"def".hex())
            self.assertFalse(pr2["ok"])
            self.assertEqual(pr2["reason"], "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER")
            pq_store.conn.close()

    def test_physical_tpm_backend_rejects_option_injection_and_truncated_read(self) -> None:
        for bad_idx in ("--version", "-x", "0x1;id", "0x123456789", "12345678"):
            with self.assertRaises(ValueError):
                PhysicalTpmMonotonicCounterBackend(bad_idx)
        with self.assertRaises(ValueError):
            PhysicalTpmMonotonicCounterBackend("0x01400001", device_path="/tmp/evil;id")
        tpm = PhysicalTpmMonotonicCounterBackend("0x01400001", device_path="/dev/tpmrm0")
        with mock.patch("espressovm.pq_bft_disclosure.subprocess.check_output", return_value=b"\x00\x01"):
            with self.assertRaises(RuntimeError):
                tpm.read()
        with mock.patch.object(tpm, "read", return_value=0):
            with self.assertRaises(ValueError):
                tpm.increment_to(10_000)


class VaultsPolicyAndProofSecurityTests(unittest.TestCase):
    def test_vaults_blocks_post_proof_beneficiary_swap_negative_fees_and_quarantine_bypass(self) -> None:
        stmt, _, good_rcpt = _make_sample_statement_and_receipt()
        verdict = verify_pinned_native_flock_receipt(stmt, good_rcpt)
        self.assertTrue(verdict.proof_accepted)

        with self.assertRaises(VaultError):
            build_signet_readonly_config(rpc_port=0)
        with self.assertRaises(VaultError):
            build_signet_readonly_config(rpc_port="38332\nconnect=1")  # type: ignore[arg-type]
        with self.assertRaises(VaultError):
            build_signet_isolated_staging_config(rpc_port=70000)

        adapter = EspressoVaultAdapter(":memory:")
        try:
            adapter.register_vault(
                vault_id=stmt.vault_id,
                network="regtest",
                custody_profile="espresso_reserve_reduced_422_n74",
                funding_txid="11" * 32,
                funding_vout=0,
                funding_script_pubkey_hex="0020" + "11" * 32,
                funded_amount_sats=200_000,
                policy_digest=stmt.policy_digest,
            )
            adapter.observe_deposit(
                stmt.vault_id,
                observed_txid="11" * 32,
                observed_vout=0,
                observed_amount_sats=200_000,
                observed_script_pubkey_hex="0020" + "11" * 32,
                confirmations=2,
                block_hash="aa" * 32,
            )
            adapter.reserve_margin(
                stmt.vault_id,
                epoch_id=stmt.epoch_id,
                usd_notional=100,
                entry_price_usd=100_000,
                long_leverage_bps=20_000,
                short_leverage_bps=10_000,
            )
            # Negative fees refused at oracle settlement
            with self.assertRaises(VaultError):
                adapter.settle_epoch_with_oracle(
                    stmt.vault_id,
                    epoch_id=stmt.epoch_id,
                    oracle_price_usd=110_000,
                    beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                    epoch_split_fee_sats=-5_000,
                    withdrawal_fee_sats=2_500,
                )
            adapter.settle_epoch_with_oracle(
                stmt.vault_id,
                epoch_id=stmt.epoch_id,
                oracle_price_usd=110_000,
                beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                epoch_split_fee_sats=2_500,
                withdrawal_fee_sats=2_500,
            )
            adapter.apply_proof_verdict(stmt.vault_id, stmt, verdict)

            # CRITICAL: Post-proof beneficiary swap MUST be rejected!
            with self.assertRaises(VaultError):
                adapter.prepare_withdrawal(
                    stmt.vault_id,
                    beneficiary_spk_hex="0014" + "ff" * 20,  # attacker beneficiary!
                    withdrawal_sats=stmt.withdrawal_sats,
                    epoch_split_fee_sats=2_500,
                    withdrawal_fee_sats=2_500,
                    csv_delay_blocks=6,
                    dispute_window_blocks=6,
                    tx_fingerprint="dd" * 32,
                    rollover_outpoint="22" * 32 + ":1",
                    rollover_script_pubkey_hex="0020" + "33" * 32,
                )

            # CRITICAL: Negative fees in prepare_withdrawal MUST be rejected!
            with self.assertRaises(VaultError):
                adapter.prepare_withdrawal(
                    stmt.vault_id,
                    beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                    withdrawal_sats=stmt.withdrawal_sats,
                    epoch_split_fee_sats=-1_000,
                    withdrawal_fee_sats=2_500,
                    csv_delay_blocks=6,
                    dispute_window_blocks=6,
                    tx_fingerprint="dd" * 32,
                    rollover_outpoint="22" * 32 + ":1",
                    rollover_script_pubkey_hex="0020" + "33" * 32,
                )

            # Missing rollover scriptPubKey when remaining > 0 MUST be rejected!
            with self.assertRaises(VaultError):
                adapter.prepare_withdrawal(
                    stmt.vault_id,
                    beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                    withdrawal_sats=stmt.withdrawal_sats,
                    epoch_split_fee_sats=2_500,
                    withdrawal_fee_sats=2_500,
                    csv_delay_blocks=6,
                    dispute_window_blocks=6,
                    tx_fingerprint="dd" * 32,
                    rollover_outpoint="22" * 32 + ":1",
                    rollover_script_pubkey_hex=None,
                )

            # Legitimate withdrawal preparation succeeds
            raw_tx = b"honest-tx-bytes"
            fp = hashlib.sha256(raw_tx).hexdigest()
            adapter.prepare_withdrawal(
                stmt.vault_id,
                beneficiary_spk_hex=stmt.beneficiary_spk_hex,
                withdrawal_sats=stmt.withdrawal_sats,
                epoch_split_fee_sats=2_500,
                withdrawal_fee_sats=2_500,
                csv_delay_blocks=6,
                dispute_window_blocks=6,
                tx_fingerprint=fp,
                rollover_outpoint="22" * 32 + ":1",
                rollover_script_pubkey_hex="0020" + "33" * 32,
            )

            # Conflicting confirmation quarantines BOTH disclosure ledger AND vault snapshot
            bad_raw = b"conflicting-onchain-bytes"
            with self.assertRaises(PermissionError):
                adapter.reconcile_confirmed_settlement(
                    stmt.vault_id,
                    confirmed_txid="99" * 32,
                    raw_tx_bytes=bad_raw,
                    tx_fingerprint=hashlib.sha256(bad_raw).hexdigest(),
                    block_hash="ee" * 32,
                )
            q_snap = adapter.get_vault(stmt.vault_id)
            self.assertEqual(q_snap.status, VaultStatus.QUARANTINED.value)

            # handle_reorg MUST NOT un-quarantine a quarantined vault!
            with self.assertRaises(PermissionError):
                adapter.handle_reorg(stmt.vault_id, invalidated_block_hash="ee" * 32)
        finally:
            adapter.close()

    def test_policy_blocks_branch_rename_csv_bypass_and_negative_outputs(self) -> None:
        policy = SettlementPolicy(
            policy_id="sec-pol-01",
            funded_outpoint=("11" * 32, 0),
            funded_amount_sats=300_000,
            funded_script_pubkey_hex="0020" + "00" * 32,
            honest_beneficiary_spk_hex="0014" + "11" * 20,
            recovery_beneficiary_spk_hex="0014" + "22" * 20,
            expected_honest_payout_sats=270_000,
            expected_recovery_payout_sats=270_000,
            dispute_window_blocks=6,
            max_fee_sats=30_000,
        )
        # Branch rename bypass with csv_delay_blocks=0 MUST fail
        renamed_tx = TransactionCommitment(
            stage="terminal",
            branch="bypass",
            inputs=(policy.funded_outpoint,),
            outputs=((270_000, policy.honest_beneficiary_spk_hex),),
            csv_delay_blocks=0,
            committed_script_sha256="aa" * 32,
            policy_digest=policy.digest(),
            tx_bytes_sha256="bb" * 32,
        )
        out = evaluate_terminal_settlement(policy, renamed_tx, is_honest_claim=True, confirmed=True)
        self.assertFalse(out.policy_conformed)
        self.assertFalse(out.legitimate_completion)
        self.assertEqual(out.rejection_reason, "unexpected_honest_branch")

        # Negative output offsetting diverted output MUST fail
        neg_tx = TransactionCommitment(
            stage="terminal",
            branch="release",
            inputs=(policy.funded_outpoint,),
            outputs=((-100_000, "0014" + "ff" * 20), (370_000, policy.honest_beneficiary_spk_hex)),
            csv_delay_blocks=6,
            committed_script_sha256="aa" * 32,
            policy_digest=policy.digest(),
            tx_bytes_sha256="cc" * 32,
        )
        out_neg = evaluate_terminal_settlement(policy, neg_tx, is_honest_claim=True, confirmed=True)
        self.assertFalse(out_neg.policy_conformed)
        self.assertEqual(out_neg.rejection_reason, "conservation_violation")

    def test_settlement_proof_path_traversal_neutralized_and_type_confusion_blocked(self) -> None:
        stmt, vbin, good_rcpt = _make_sample_statement_and_receipt()

        # Path traversal in tampered_inputs name MUST NOT escape tempdir
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake_flock"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            escape_target = Path(tmp) / "escaped_file.bin"
            called_paths: list[Path] = []

            def _fake_run(cmd, **_kw):
                called_paths.extend(Path(p) for p in cmd[2:])
                m = mock.MagicMock()
                m.returncode = 0
                m.stdout = "accepted\n" if len(called_paths) == 2 else "rejected\n"
                return m

            with mock.patch("espressovm.settlement_proof.subprocess.run", side_effect=_fake_run):
                verify_with_native_flock_binary(
                    stmt, vbin, fake_bin, tampered_inputs=[("../../escaped_file", b"evil")]
                )
            self.assertFalse(escape_target.exists())
            self.assertTrue(all(".." not in p.parts for p in called_paths))

        # Bool-as-int / type confusion in pinned receipt validators
        bad_flock = dict(good_rcpt, negative_controls_checked=True, negative_controls_rejected=True)
        self.assertFalse(verify_pinned_native_flock_receipt(stmt, bad_flock).proof_accepted)
        bad_flock_cdig = dict(good_rcpt, circuit_or_spec_digest="00" * 32)
        self.assertFalse(verify_pinned_native_flock_receipt(stmt, bad_flock_cdig).proof_accepted)

        # Causal dispute receipt: acceptnonstdtxn=False (bool!) MUST fail
        bad_causal = {
            "schema": "shz-espresso-signet-causal-dispute/v1",
            "network": "signet",
            "observed_genesis_hash": SIGNET_GENESIS_HASH,
            "bip325_coinbase_magic": "ecc7daa2",
            "acceptnonstdtxn": False,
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
        ok_c, errs_c = verify_pinned_signet_causal_dispute_receipt(bad_causal)
        self.assertFalse(ok_c)
        self.assertIn("acceptnonstdtxn_not_zero", errs_c)

        # STARK receipt: bool mode/segments/proof_bytes and non-hex image_id MUST fail without crashing
        j0 = b"SGZK\x01\x00" + b"\x11" * 144
        j1 = b"SGZK\x01\x01" + b"\x22" * 212
        bad_stark = {
            "schema": "pq-signet01-stark-receipt/v1",
            "network": "signet",
            "genesis_hash": SIGNET_GENESIS_HASH,
            "bip325_magic_verified": "ecc7daa2",
            "testnet4_genesis_rejected_control": True,
            "risc0_version": "3.1.0",
            "canonical_chain_selection": False,
            "full_utxo_consensus": False,
            "offchain_verification_only": True,
            "custody_authorized": False,
            "security_qualification": "UNVERIFIED",
            "release_qualified": False,
            "claims": {
                "signet_genesis": {
                    "mode": False,  # bool!
                    "hashfn": "poseidon2",
                    "dev_mode": False,
                    "groth16_wrapper": False,
                    "verify_controls_passed": 3,
                    "image_id": "z" * 64,  # non-hex!
                    "journal_hex": 12345,  # non-str!
                    "journal_sha256": hashlib.sha256(j0).hexdigest(),
                    "proof_bytes": True,  # bool!
                    "segments": True,  # bool!
                },
                "signet_tip": {
                    "mode": True,  # bool!
                    "hashfn": "poseidon2",
                    "dev_mode": False,
                    "groth16_wrapper": False,
                    "verify_controls_passed": 3,
                    "image_id": "z" * 64,
                    "journal_hex": j1.hex(),
                    "journal_sha256": hashlib.sha256(j1).hexdigest(),
                    "proof_bytes": 1000,
                    "segments": 1,
                },
            },
        }
        v_stark = verify_pinned_signet_stark_receipt(
            bad_stark,
            statement_id=stmt.statement_id,
            policy_digest=stmt.policy_digest,
            terminal_metadata_root=stmt.terminal_metadata_root,
            public_192b_sha256=stmt.public_192b_sha256,
            verifier_input_sha256=stmt.verifier_input_sha256,
            payout_amount_sats=stmt.withdrawal_sats,
        )
        self.assertFalse(v_stark.proof_accepted)

        # Non-dict inputs fail closed across receipt/bundle verifiers
        self.assertFalse(verify_pinned_gsv_authority_gym_receipt({"honest_and2_truth_table": ["bad"]})[0])
        self.assertFalse(verify_pinned_flock_boundary_receipt({"malformed_fm06_parser_controls": {"controls_tested": True}})[0])
        self.assertFalse(verify_evidence_bundle("not-a-dict")[0])  # type: ignore[arg-type]

        # testnet4 rejects invalid trusted_digest before opening verifier
        with self.assertRaises(ValueError):
            verify_testnet4("state", Path("nonexistent"), Path("nonexistent"), "NOT_HEX")


class ExperimentalConsensusSecurityTests(unittest.TestCase):
    def test_duplicate_input_double_spend_and_inflation_blocked(self) -> None:
        chain = ExperimentalPQConsensusChain()
        dest_spk = b"\x00\x14" + b"\x11" * 20
        u = chain.mint_synthetic_utxo("dup-test", 100_000, chain.fee_input_spk)
        height_before = chain.height
        # Attempt spending the SAME UTXO twice to mint 190,000 sats from 100,000 sats!
        raw = serialize_multi_in_segwit_tx(
            version=2,
            inputs=[TxIn(u[0], u[1], 0xFFFFFFFD), TxIn(u[0], u[1], 0xFFFFFFFD)],
            outputs=[TxOut(190_000, dest_spk)],
            witnesses=[[b"\x01"], [b"\x01"]],
        )
        res = chain.validate_and_mine_tx(raw)
        self.assertFalse(res["accepted"])
        self.assertIn("duplicate_input_outpoint", res["reason"])
        self.assertEqual(chain.height, height_before)
        self.assertIn(u, chain.utxos)

    def test_csv_time_bit_version_1_cleanstack_and_negative_zero_blocked(self) -> None:
        chain = ExperimentalPQConsensusChain()
        dest_spk = b"\x00\x14" + b"\x22" * 20
        outs = [TxOut(90_000, dest_spk)]

        # 1. BIP-68 time-flag bit (1<<22) MUST NOT bypass block-based CSV(6)
        seq_time_flag = (1 << 22) | 1  # numerically 4_194_305 > 6, but time-based!
        ctv_time = bip119_ctv_template_hash(version=2, locktime=0, sequences=[seq_time_flag], outputs=[(90_000, dest_spk)])
        leaf_csv = _push(bytes([6])) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + _push(ctv_time) + bytes([OP_CHECKTEMPLATEVERIFY])
        spk = b"\x52\x20" + p2mr_leaf_hash(leaf_csv)
        u = chain.mint_synthetic_utxo("csv-time-flag", 100_000, spk)
        chain.advance_empty_blocks(10)
        raw_time = serialize_multi_in_segwit_tx(
            version=2, inputs=[TxIn(u[0], u[1], seq_time_flag)], outputs=outs, witnesses=[[leaf_csv, bytes([0xC0])]]
        )
        r_time = chain.validate_and_mine_tx(raw_time)
        self.assertFalse(r_time["accepted"])
        self.assertEqual(r_time["reason"], "csv_sequence_type_mismatch")

        # 2. tx.version == 1 MUST fail CSV
        ctv_v1 = bip119_ctv_template_hash(version=1, locktime=0, sequences=[6], outputs=[(90_000, dest_spk)])
        leaf_v1 = _push(bytes([6])) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + _push(ctv_v1) + bytes([OP_CHECKTEMPLATEVERIFY])
        u_v1 = chain.mint_synthetic_utxo("csv-v1", 100_000, b"\x52\x20" + p2mr_leaf_hash(leaf_v1))
        chain.advance_empty_blocks(10)
        raw_v1 = serialize_multi_in_segwit_tx(
            version=1, inputs=[TxIn(u_v1[0], u_v1[1], 6)], outputs=outs, witnesses=[[leaf_v1, bytes([0xC0])]]
        )
        r_v1 = chain.validate_and_mine_tx(raw_v1)
        self.assertFalse(r_v1["accepted"])
        self.assertEqual(r_v1["reason"], "csv_requires_tx_version_2")

        # 3. Unclean stack (>1 item) and negative zero (b"\x80") MUST fail
        pre = b"preimage"
        h_pre = hashlib.sha256(pre).digest()
        ctv_ok = bip119_ctv_template_hash(version=2, locktime=0, sequences=[0xFFFFFFFD], outputs=[(90_000, dest_spk)])
        leaf_disp = bytes([OP_SHA256]) + _push(h_pre) + bytes([OP_EQUALVERIFY]) + _push(ctv_ok) + bytes([OP_CHECKTEMPLATEVERIFY])
        u_cs = chain.mint_synthetic_utxo("cleanstack", 100_000, b"\x52\x20" + p2mr_leaf_hash(leaf_disp))
        raw_extra = serialize_multi_in_segwit_tx(
            version=2, inputs=[TxIn(u_cs[0], u_cs[1], 0xFFFFFFFD)], outputs=outs,
            witnesses=[[b"\x01", pre, leaf_disp, bytes([0xC0])]],
        )
        self.assertFalse(chain.validate_and_mine_tx(raw_extra)["accepted"])

        leaf_neg0 = _push(b"\x80")
        u_n0 = chain.mint_synthetic_utxo("negzero", 100_000, b"\x52\x20" + p2mr_leaf_hash(leaf_neg0))
        raw_n0 = serialize_multi_in_segwit_tx(
            version=2, inputs=[TxIn(u_n0[0], u_n0[1], 0xFFFFFFFD)], outputs=outs,
            witnesses=[[leaf_neg0, bytes([0xC0])]],
        )
        self.assertFalse(chain.validate_and_mine_tx(raw_n0)["accepted"])

    def test_malformed_wire_tx_and_shrincs_bounds(self) -> None:
        # Truncated & oversized varint wire transactions fail cleanly with ValueError
        for bad in (b"", b"\x02\x00\x00\x00", struct.pack("<i", 2) + b"\xfe\xff\xff\xff\x7f"):
            with self.assertRaises(ValueError):
                parse_segwit_tx(bad)

        # Out-of-range stateful leaf / max_leaves rejected
        sk = b"\x11" * 16
        pk = b"\x22" * 16
        tree = shrincs_stateful_keygen(sk, pk)
        with self.assertRaises(ValueError):
            shrincs_stateful_sign(sk, tree, 16, b"msg")
        with self.assertRaises(ValueError):
            shrincs_stateful_sign(sk, tree, -1, b"msg")
        self.assertFalse(shrincs_stateful_verify(b"\x22" * 8, tree["stateful_root"], b"msg", b"\x00" * 324)[0])
        slh_mat = hashlib.shake_256(b"bounds-slh").digest(48)
        _, slh_sk = slh_dsa_keygen_from_seed(slh_mat[:16], slh_mat[16:32], slh_mat[32:48], SLH_DSA_SHA2_128S)
        with self.assertRaises(ValueError):
            DurableStatefulShrincsSigner(sk, pk, slh_sk, max_leaves=17)


if __name__ == "__main__":
    unittest.main()
