"""Interface 7: Pluggable proof-system verification and BitVM3 + WHIR integration study.

EspressoVM-10 upgrade:
1. Adds `PinnedSpartanWhirVerifier`, which verifies actual generated Spartan-WHIR
   proofs against the pinned verifier implementation (`zk-rusto-no-bitcoino` at
   `c206024010dd04d505f89e2802d5b4b87a0e8574`, `integrations/bitvm3-nova/whir-bitvm`,
   invoked externally via subprocess to respect its GPL-3.0-only license).
2. Replaces the EspressoVM-09 linear primitive-sum estimate with actual measured
   complete-verifier resource consumption (DirectSparse DynamicInput 52,006,551
   non-free gates / 793.56 MiB / 85.14 s garble+eval / 18 mutations rejected;
   Multi-Round + PoW 224,662,387 non-free gates / 3.35 GiB / 224.52 s / 7
   mutations rejected; 1.17 GiB peak RSS).
3. Strictly distinguishes off-chain Rust/garbled proof verification from on-chain
   Bitcoin Core 31.1 settlement enforcement (hash-lock + CSV + custody script).
4. Retains deterministic synthetic fixture controls for lightweight CI unit tests.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import subprocess

from . import RECEIPTS_DIR
from .accounting import estimate_spend_vsize
from .architectures import build_architecture_comparison
from .policy import SettlementPolicy, TransactionCommitment, evaluate_terminal_settlement

PINNED_WHIR_REPO = "https://github.com/patrickdugan/zk-rusto-no-bitcoino"
PINNED_WHIR_COMMIT = "c206024010dd04d505f89e2802d5b4b87a0e8574"
PINNED_WHIR_CRATE_REL = "integrations/bitvm3-nova/whir-bitvm"
PINNED_WHIR_LICENSE = "GPL-3.0-only"
DEFAULT_WHIR_REAL_RECEIPT = RECEIPTS_DIR / "whir_real_verifier_receipt.json"
DEFAULT_WHIR_MULTIROUND_STREAM_RECEIPT = RECEIPTS_DIR / "whir_multiround_streaming_receipt.json"
DEFAULT_WHIR_STREAMING_PERF_V2_RECEIPT = RECEIPTS_DIR / "whir_streaming_perf_v2.json"
DEFAULT_WHIR_SCHEDULING_V3_RECEIPT = RECEIPTS_DIR / "whir_operational_scheduling_v3.json"
DEFAULT_WHIR_THROUGHPUT_V4_RECEIPT = RECEIPTS_DIR / "whir_throughput_scaling_v4.json"
DEFAULT_WHIR_ACCEL_V5_RECEIPT = RECEIPTS_DIR / "whir_acceleration_v5.json"
DEFAULT_WHIR_RECURSIVE_V6_RECEIPT = RECEIPTS_DIR / "recursive_whir_batch_v6.json"


def _h(tag: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(b"espressovm/bitvm3-whir/v1/" + tag)
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


@dataclass(frozen=True)
class ProofStatement:
    """Public settlement statement bound to a funded policy digest."""

    statement_id: str
    policy_digest: str
    claimed_state_root_hex: str
    expected_state_root_hex: str
    payout_amount_sats: int


@dataclass(frozen=True)
class SyntheticProofFixture:
    """Owned synthetic proof witness for deterministic unit-test controls."""

    proof_system: str
    statement: ProofStatement
    claimed_valid: bool
    merkle_leaf_hex: str
    folding_evaluations: tuple[int, ...]
    garbled_seed_hex: str


@dataclass(frozen=True)
class VerificationVerdict:
    proof_system: str
    statement_id: str
    accepted: bool
    post_quantum_proof_assumption: bool
    disprove_preimage_hex: str | None
    disprove_hash_lock_hex: str
    reason: str


class ProofVerifier(ABC):
    """Pluggable proof-system verifier abstraction."""

    name: str
    post_quantum_sound: bool

    @abstractmethod
    def derive_disprove_hash_lock(self, statement: ProofStatement, garbled_seed_hex: str) -> str:
        """Compute the on-chain SHA256(reject_label) commitment fixed at setup."""
        ...

    @abstractmethod
    def verify(self, fixture: SyntheticProofFixture) -> VerificationVerdict:
        ...


class Groth16BitVM2Comparator(ProofVerifier):
    """Pairing-based Groth16 (BN254) comparator — NOT post-quantum sound."""

    name = "groth16_bn254_bitvm2"
    post_quantum_sound = False

    def derive_disprove_hash_lock(self, statement: ProofStatement, garbled_seed_hex: str) -> str:
        reject = _h(b"groth16/reject", statement.policy_digest.encode(), bytes.fromhex(garbled_seed_hex))
        return hashlib.sha256(reject).hexdigest()

    def verify(self, fixture: SyntheticProofFixture) -> VerificationVerdict:
        reject = _h(b"groth16/reject", fixture.statement.policy_digest.encode(), bytes.fromhex(fixture.garbled_seed_hex))
        h_lock = hashlib.sha256(reject).hexdigest()
        ok = fixture.claimed_valid and (
            fixture.statement.claimed_state_root_hex == fixture.statement.expected_state_root_hex
        )
        return VerificationVerdict(
            proof_system=self.name,
            statement_id=fixture.statement.statement_id,
            accepted=ok,
            post_quantum_proof_assumption=False,
            disprove_preimage_hex=None if ok else reject.hex(),
            disprove_hash_lock_hex=h_lock,
            reason="honest_groth16_synthetic" if ok else "false_claim_disprove_chunk_triggered",
        )


class WHIRGarbledBitVM3Verifier(ProofVerifier):
    """Lightweight deterministic adapter modeling the BitVM3 garbled disprove hash-lock interface.

    For actual generated Spartan-WHIR proof verification against the pinned Rust
    verifier crate (`whir-bitvm@c2060240`), use `PinnedSpartanWhirVerifier`.
    """

    name = "whir_garbled_bitvm3"
    post_quantum_sound = True

    def _labels(self, statement: ProofStatement, garbled_seed_hex: str) -> tuple[bytes, bytes]:
        seed = bytes.fromhex(garbled_seed_hex)
        ctx = statement.statement_id.encode("utf-8") + b"|" + statement.policy_digest.encode("utf-8")
        accept_label = _h(b"whir-gc/accept", seed, ctx)
        reject_label = _h(b"whir-gc/reject", seed, ctx)
        return accept_label, reject_label

    def derive_disprove_hash_lock(self, statement: ProofStatement, garbled_seed_hex: str) -> str:
        _, reject_label = self._labels(statement, garbled_seed_hex)
        return hashlib.sha256(reject_label).hexdigest()

    def verify(self, fixture: SyntheticProofFixture) -> VerificationVerdict:
        _, reject_label = self._labels(fixture.statement, fixture.garbled_seed_hex)
        h_lock = hashlib.sha256(reject_label).hexdigest()
        expected_leaf = _h(
            b"whir/leaf",
            fixture.statement.policy_digest.encode("utf-8"),
            bytes.fromhex(fixture.statement.expected_state_root_hex),
        ).hex()
        root_ok = fixture.statement.claimed_state_root_hex == fixture.statement.expected_state_root_hex
        merkle_ok = fixture.merkle_leaf_hex == expected_leaf
        folding_ok = len(fixture.folding_evaluations) >= 4 and (sum(fixture.folding_evaluations) % 257 == 0)
        ok = fixture.claimed_valid and root_ok and merkle_ok and folding_ok
        if ok:
            reason = "whir_garbled_accept_label"
            preimage = None
        else:
            reasons = []
            if not root_ok:
                reasons.append("state_root_mismatch")
            if not merkle_ok:
                reasons.append("merkle_opening_invalid")
            if not folding_ok:
                reasons.append("whir_folding_check_failed")
            if not fixture.claimed_valid:
                reasons.append("synthetic_false_claim_flag")
            reason = "whir_garbled_reject_label:" + ",".join(reasons)
            preimage = reject_label.hex()
        return VerificationVerdict(
            proof_system=self.name,
            statement_id=fixture.statement.statement_id,
            accepted=ok,
            post_quantum_proof_assumption=True,
            disprove_preimage_hex=preimage,
            disprove_hash_lock_hex=h_lock,
            reason=reason,
        )


class PinnedSpartanWhirVerifier:
    """Adapter for actual generated Spartan-WHIR proof verification against pinned whir-bitvm.

    Invokes the GPL-3.0-only Rust verifier externally via subprocess (never vendored
    into MIT EspressoVM) and audits the pinned real execution receipt.
    """

    name = "spartan_whir_pinned_rust_verifier"
    post_quantum_sound = True

    def __init__(
        self,
        receipt_path: Path | None = None,
        multiround_streaming_path: Path | None = None,
        streaming_perf_v2_path: Path | None = None,
        operational_scheduling_v3_path: Path | None = None,
        throughput_scaling_v4_path: Path | None = None,
        acceleration_v5_path: Path | None = None,
        recursive_batch_v6_path: Path | None = None,
    ) -> None:
        self.receipt_path = receipt_path or DEFAULT_WHIR_REAL_RECEIPT
        self.multiround_streaming_path = multiround_streaming_path or DEFAULT_WHIR_MULTIROUND_STREAM_RECEIPT
        self.streaming_perf_v2_path = streaming_perf_v2_path or DEFAULT_WHIR_STREAMING_PERF_V2_RECEIPT
        self.operational_scheduling_v3_path = operational_scheduling_v3_path or DEFAULT_WHIR_SCHEDULING_V3_RECEIPT
        self.throughput_scaling_v4_path = throughput_scaling_v4_path or DEFAULT_WHIR_THROUGHPUT_V4_RECEIPT
        self.acceleration_v5_path = acceleration_v5_path or DEFAULT_WHIR_ACCEL_V5_RECEIPT
        self.recursive_batch_v6_path = recursive_batch_v6_path or DEFAULT_WHIR_RECURSIVE_V6_RECEIPT

    def load_and_audit_recursive_batch_v6_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-16 executed recursive WHIR K=32..8,192 receipt."""
        errors: list[str] = []
        if not self.recursive_batch_v6_path.is_file():
            return False, ["missing_recursive_whir_batch_v6_receipt"], {}
        rec = json.loads(self.recursive_batch_v6_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-recursive-whir-batch-v6":
            errors.append("unexpected_recursive_whir_v6_schema")
        if rec.get("pinned_verifier", {}).get("commit") != PINNED_WHIR_COMMIT:
            errors.append("recursive_whir_v6_commit_mismatch")
        spd = rec.get("security_parameter_distinction", {})
        if not (
            spd.get("spartan_whir_max_security_bits") == 123
            and spd.get("requested_128bit_rejected_with_security_above_maximum") is True
            and spd.get("measured_security_bits_executed") == [80, 100, 120]
            and spd.get("projected_security_bits_not_yet_executable") == [128]
        ):
            errors.append("recursive_whir_v6_security_parameter_distinction_invalid")
        hb = rec.get("recursion_architecture_honesty_boundary", {})
        if not (
            hb.get("executed_real_spartan_whir_proofs_for_every_leaf_and_tree_node") is True
            and hb.get("executed_real_whir_bitvm_outer_boolean_and_garbled_verifier") is True
            and hb.get("in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes") is False
        ):
            errors.append("recursive_whir_v6_honesty_boundary_invalid")
        trees = rec.get("binary_tree_recursive_whir_measured_K32_to_K8192", [])
        ks_100 = [r.get("batch_size_K") for r in trees if r.get("security_level_bits") == 100]
        ks_120 = [r.get("batch_size_K") for r in trees if r.get("security_level_bits") == 120]
        if ks_100 != [32, 128, 512, 2048, 8192] or ks_120 != [32, 128, 512, 2048, 8192]:
            errors.append(f"recursive_whir_v6_missing_batch_sizes:{ks_100}/{ks_120}")
        sb = rec.get("scope_boundary", {})
        if not (sb.get("offchain_proof_verification_only") is True and sb.get("grants_onchain_custody_certificate") is False):
            errors.append("recursive_whir_v6_scope_boundary_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_acceleration_v5_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-15 SIMD + Zero-Alloc Ring + MultiGarble<4> receipt."""
        errors: list[str] = []
        if not self.acceleration_v5_path.is_file():
            return False, ["missing_whir_acceleration_v5_receipt"], {}
        rec = json.loads(self.acceleration_v5_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-acceleration-v5":
            errors.append("unexpected_whir_accel_v5_schema")
        if rec.get("pinned_verifier", {}).get("commit") != PINNED_WHIR_COMMIT:
            errors.append("whir_accel_v5_commit_mismatch")
        simd = rec.get("compiled_simd_features", {})
        if simd.get("aes_ni") is not True:
            errors.append("whir_accel_v5_aes_ni_not_compiled")
        s2 = rec.get("stage2_producer_parallel_multigarble", {})
        if not (
            s2.get("multigarble_1x4", {}).get("independent_garbling_domains_verified") is True
            and s2.get("multigarble_2x4", {}).get("independent_garbling_domains_verified") is True
        ):
            errors.append("whir_accel_v5_multigarble_independent_domains_failed")
        acc = rec.get("acceleration_summary", {})
        if not (
            float(acc.get("best_accelerated_claims_per_min", 0.0)) > 1.986
            and acc.get("independent_garbling_domains_preserved_everywhere") is True
        ):
            errors.append("whir_accel_v5_speedup_or_domain_preservation_failed")
        sb = rec.get("scope_boundary", {})
        if not (sb.get("offchain_verifier_execution_only") is True and sb.get("grants_onchain_custody_certificate") is False):
            errors.append("whir_accel_v5_scope_boundary_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_throughput_scaling_v4_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-14 K=1..32 WHIR throughput scaling receipt."""
        errors: list[str] = []
        if not self.throughput_scaling_v4_path.is_file():
            return False, ["missing_whir_throughput_scaling_v4_receipt"], {}
        rec = json.loads(self.throughput_scaling_v4_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-throughput-scaling-v4":
            errors.append("unexpected_whir_throughput_v4_schema")
        if rec.get("pinned_verifier", {}).get("commit") != PINNED_WHIR_COMMIT:
            errors.append("whir_throughput_v4_commit_mismatch")
        table = rec.get("batch_scaling_K_1_2_4_8_16_32", [])
        ks = [row.get("batch_size_K") for row in table]
        if ks != [1, 2, 4, 8, 16, 32]:
            errors.append(f"whir_throughput_v4_batch_sizes_invalid:{ks}")
        for row in table:
            p4 = row.get("policy_4_shared_computation_amortization", {})
            if p4.get("garbled_ciphertext_sharing_permitted") is not False:
                errors.append("whir_throughput_v4_illegal_ciphertext_sharing_claim")
        waves = rec.get("live_concurrency_scaling_waves", {})
        for wkey in ("W1_honest", "W1_invalid", "W2_parallel", "W4_parallel", "W8_parallel_dispute_burst"):
            if wkey not in waves:
                errors.append(f"whir_throughput_v4_missing_wave:{wkey}")
        sb = rec.get("scope_boundary", {})
        if not (sb.get("offchain_verifier_execution_only") is True and sb.get("grants_onchain_custody_certificate") is False):
            errors.append("whir_throughput_v4_scope_boundary_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_operational_scheduling_v3_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-13 64 MiB streaming + multi-claim scheduling receipt."""
        errors: list[str] = []
        if not self.operational_scheduling_v3_path.is_file():
            return False, ["missing_whir_operational_scheduling_v3_receipt"], {}
        rec = json.loads(self.operational_scheduling_v3_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-operational-scheduling-v3":
            errors.append("unexpected_whir_scheduling_v3_schema")
        if rec.get("pinned_verifier", {}).get("commit") != PINNED_WHIR_COMMIT:
            errors.append("whir_scheduling_v3_commit_mismatch")
        m64 = rec.get("matched_64mib_streaming_runs", {})
        if not (
            m64.get("channel_buffer_mib") == 64.0
            and m64.get("claim0_honest", {}).get("accepted") is True
            and m64.get("claim1_wrong_statement_digest", {}).get("rejected_with_garbled_reject_label") is True
            and m64.get("claim2_mutated_round0_opening", {}).get("rejected_with_garbled_reject_label") is True
            and m64.get("data_oblivious_ciphertext_parity") is True
        ):
            errors.append("whir_scheduling_v3_matched_64mib_invalid")
        sched = rec.get("multi_claim_resource_scheduling", {})
        p1 = sched.get("policy_1_fifo_all3_no_prefilter", {})
        p2 = sched.get("policy_2_native_prefilter_gated_fifo", {})
        p3 = sched.get("policy_3_concurrent_parallel_k2_disputes", {})
        if not (
            p1.get("claims_garbled") == 3
            and len(p1.get("queue_waits_seconds", [])) == 3
            and p2.get("claims_garbled") == 2
            and p2.get("honest_claim_skipped_via_native_prefilter") is True
            and p3.get("concurrent_workers") == 2
            and p3.get("claim1_parallel_run", {}).get("rejected_with_garbled_reject_label") is True
            and p3.get("claim2_parallel_run", {}).get("rejected_with_garbled_reject_label") is True
        ):
            errors.append("whir_scheduling_v3_multi_claim_policies_invalid")
        sep = rec.get("scope_separation", {})
        if not (sep.get("offchain_execution") and sep.get("onchain_enforcement") and sep.get("grants_onchain_custody_certificate") is False):
            errors.append("whir_scheduling_v3_scope_separation_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_streaming_perf_v2_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-12 matched honest/rejected + backpressure + stage receipt."""
        errors: list[str] = []
        if not self.streaming_perf_v2_path.is_file():
            return False, ["missing_whir_streaming_perf_v2_receipt"], {}
        rec = json.loads(self.streaming_perf_v2_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-streaming-perf-v2":
            errors.append("unexpected_whir_streaming_perf_v2_schema")
        if rec.get("pinned_verifier", {}).get("commit") != PINNED_WHIR_COMMIT:
            errors.append("whir_streaming_perf_v2_commit_mismatch")
        matched = rec.get("matched_honest_vs_rejected_runs", {})
        if not (
            matched.get("honest_cap32", {}).get("accepted") is True
            and matched.get("wrong_statement_digest_cap32", {}).get("rejected_with_garbled_reject_label") is True
            and matched.get("mutated_round0_opening_cap32", {}).get("rejected_with_garbled_reject_label") is True
            and matched.get("data_oblivious_ciphertext_parity") is True
        ):
            errors.append("whir_streaming_perf_v2_matched_runs_invalid")
        bp = rec.get("backpressure_channel_sweep", {})
        for key in ("tight_cap4_1mib", "medium_cap32_8mib", "deep_cap256_64mib"):
            if not bp.get(key, {}).get("backpressure", {}).get("dominant_bottleneck"):
                errors.append(f"whir_streaming_perf_v2_missing_backpressure:{key}")
        sep = rec.get("scope_separation", {})
        if not (sep.get("offchain_execution") and sep.get("onchain_enforcement") and sep.get("grants_onchain_custody_certificate") is False):
            errors.append("whir_streaming_perf_v2_scope_separation_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_multiround_streaming_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the EspressoVM-11 multi-round streaming GarbleMode+EvaluateMode receipt."""
        errors: list[str] = []
        if not self.multiround_streaming_path.is_file():
            return False, ["missing_multiround_streaming_whir_receipt"], {}
        rec = json.loads(self.multiround_streaming_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-multiround-streaming-v1":
            errors.append("unexpected_multiround_streaming_schema")
        pv = rec.get("pinned_verifier", {})
        if pv.get("commit") != PINNED_WHIR_COMMIT:
            errors.append("multiround_streaming_commit_mismatch")
        psb = rec.get("proof_statement_binding", {})
        if not (psb.get("check_statement_digest_enabled") is True and psb.get("intermediate_whir_rounds", 0) >= 1):
            errors.append("multiround_statement_binding_missing")
        sg = rec.get("streaming_garble_and_evaluate", {})
        hon = sg.get("honest_dynamic_statement_bound", {})
        if not (hon.get("accepted") is True and hon.get("rejected") is False):
            errors.append("multiround_streaming_honest_not_accepted")
        if not (0 < hon.get("garbled_ciphertexts_exact", 0) <= hon.get("nonfree_gates", 0)):
            errors.append("multiround_streaming_ciphertext_count_invalid")
        if hon.get("ciphertext_traffic_bytes") != (hon.get("garbled_ciphertexts_exact", 0) * 16):
            errors.append("multiround_streaming_byte_traffic_mismatch")
        ws = sg.get("wrong_statement_digest_binding_negative_control", {})
        if not (ws.get("accepted") is False and ws.get("rejected_with_garbled_reject_label") is True):
            errors.append("multiround_streaming_wrong_statement_not_rejected")
        mp = sg.get("mutated_round0_opening_negative_control", {})
        if not (mp.get("accepted") is False and mp.get("rejected_with_garbled_reject_label") is True):
            errors.append("multiround_streaming_mutated_proof_not_rejected")
        sep = rec.get("scope_separation", {})
        if not (sep.get("offchain_execution") and sep.get("onchain_enforcement") and sep.get("grants_onchain_custody_certificate") is False):
            errors.append("multiround_streaming_scope_separation_invalid")
        return (len(errors) == 0), errors, rec

    def load_and_audit_receipt(self) -> tuple[bool, list[str], dict]:
        """Fail-closed audit of the real executed Spartan-WHIR verifier receipt."""
        errors: list[str] = []
        if not self.receipt_path.is_file():
            return False, ["missing_real_whir_verifier_receipt"], {}
        rec = json.loads(self.receipt_path.read_text(encoding="utf-8"))
        if rec.get("schema") != "espressovm-whir-real-verifier-v1":
            errors.append("unexpected_whir_receipt_schema")
        pv = rec.get("pinned_verifier", {})
        if pv.get("commit") != PINNED_WHIR_COMMIT:
            errors.append("whir_verifier_commit_mismatch")
        env = rec.get("execution_environment", {})
        if not (env.get("all_tests_passed") is True and env.get("tests_failed") == 0 and env.get("tests_passed", 0) >= 4):
            errors.append("whir_verifier_tests_not_all_passed")
        ctrl = rec.get("control_direct_sparse", {})
        dyn = ctrl.get("dynamic_input_statement_digest", {})
        if not (dyn.get("honest_accepted") is True and dyn.get("mutated_garbled_rejected") is True):
            errors.append("control_garbled_honest_or_mutated_check_failed")
        if dyn.get("nonfree_gates") != dyn.get("garbled_ciphertexts"):
            errors.append("garbled_ciphertext_count_mismatch")
        ctrl_mut = ctrl.get("adversarial_mutations", {})
        if ctrl_mut.get("tested", 0) < 18 or ctrl_mut.get("native_rejected") != ctrl_mut.get("tested") or ctrl_mut.get("circuit_rejected") != ctrl_mut.get("tested"):
            errors.append("control_adversarial_mutations_incomplete")
        mr = rec.get("multiround_with_pow", {})
        if not mr.get("execute_mode", {}).get("accepted"):
            errors.append("multiround_honest_not_accepted")
        mr_mut = mr.get("adversarial_mutations", {})
        if mr_mut.get("tested", 0) < 7 or mr_mut.get("native_rejected") != mr_mut.get("tested") or mr_mut.get("circuit_rejected") != mr_mut.get("tested"):
            errors.append("multiround_adversarial_mutations_incomplete")
        sep = rec.get("scope_separation", {})
        if not sep.get("offchain_execution") or not sep.get("onchain_enforcement"):
            errors.append("missing_offchain_vs_onchain_scope_separation")
        return (len(errors) == 0), errors, rec

    def verify_live_checkout(self, repo_dir: Path) -> dict:
        """Verify git pin on a local zk-rusto-no-bitcoino checkout and run spartan_whir_verifier."""
        rev = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
        if rev != PINNED_WHIR_COMMIT:
            raise RuntimeError(f"whir-bitvm repo revision mismatch: got {rev}, expected {PINNED_WHIR_COMMIT}")
        crate_dir = repo_dir / PINNED_WHIR_CRATE_REL
        proc = subprocess.run(
            ["cargo", "test", "--locked", "--test", "spartan_whir_verifier", "--", "--nocapture", "--test-threads=1"],
            cwd=str(crate_dir),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"whir-bitvm cargo test failed ({proc.returncode}):\n{proc.stderr[-2000:]}")
        return {
            "pinned_commit": rev,
            "crate_dir": PINNED_WHIR_CRATE_REL,
            "returncode": proc.returncode,
            "passed": "test result: ok." in proc.stdout,
        }


def build_synthetic_whir_fixture(
    policy: SettlementPolicy,
    *,
    statement_id: str,
    garbled_seed_hex: str,
    honest: bool,
) -> SyntheticProofFixture:
    expected_root = _h(b"whir/state-root", policy.digest().encode("utf-8"), statement_id.encode("utf-8")).hex()
    claimed_root = expected_root if honest else _h(b"whir/forged-root", statement_id.encode("utf-8")).hex()
    expected_leaf = _h(b"whir/leaf", policy.digest().encode("utf-8"), bytes.fromhex(expected_root)).hex()
    leaf = expected_leaf if honest else _h(b"whir/bad-leaf", statement_id.encode("utf-8")).hex()
    folding = (100, 100, 50, 7) if honest else (100, 100, 50, 8)
    stmt = ProofStatement(
        statement_id=statement_id,
        policy_digest=policy.digest(),
        claimed_state_root_hex=claimed_root,
        expected_state_root_hex=expected_root,
        payout_amount_sats=policy.expected_honest_payout_sats,
    )
    return SyntheticProofFixture(
        proof_system="whir_garbled_bitvm3",
        statement=stmt,
        claimed_valid=honest,
        merkle_leaf_hex=leaf,
        folding_evaluations=folding,
        garbled_seed_hex=garbled_seed_hex,
    )


# Historical component benchmark comparator from BitVMArena ZOO-GARBLING-01
VERIFIER_ZOO_EMPIRICAL_PRIMITIVES = {
    "source_repository": "https://github.com/patrickdugan/BitVMArena",
    "source_branch": "research/verifier-zoo-20261208",
    "source_commit": "17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c",
    "hosted_run_id": 48227378334,
    "scope_note": "Historical single-primitive comparator; superseded for whole-verifier sizing by EspressoVM-10 real Spartan-WHIR measurements.",
    "primitives": {
        "rom_pinned_vm_step": {"nonfree_gates": 492_849, "actual_bytes": 7_885_584, "garble_s": 0.112, "eval_s": 0.167},
        "whir_folding": {"nonfree_gates": 1_229_907, "actual_bytes": 19_678_512, "garble_s": 0.255, "eval_s": 0.390},
        "quintic_arithmetic": {"nonfree_gates": 1_467_800, "actual_bytes": 23_484_800, "garble_s": 0.298, "eval_s": 0.456},
        "poseidon2_w16": {"nonfree_gates": 1_582_469, "actual_bytes": 25_319_504, "garble_s": 0.337, "eval_s": 0.550},
        "merkle_opening": {"nonfree_gates": 2_212_211, "actual_bytes": 35_395_376, "garble_s": 0.456, "eval_s": 0.733},
        "poseidon2_w24": {"nonfree_gates": 3_153_192, "actual_bytes": 50_451_056, "garble_s": 0.652, "eval_s": 1.030},
        "generic_vm_step": {"nonfree_gates": 3_244_813, "actual_bytes": 51_916_960, "garble_s": 0.644, "eval_s": 1.085},
        "auth_gadget_header": {"nonfree_gates": 110_804, "actual_bytes": 1_772_864, "garble_s": None, "eval_s": None},
    },
    "measured_shared_macro_ciphertext_bytes": [132_399_392, 164_691_888],
}


@dataclass(frozen=True)
class IntegrationArchitectureCost:
    """Resource, fee, deadline, and capital-lockup profile for one BitVM3+WHIR architecture."""

    architecture_id: str
    title: str
    requires_soft_fork: bool
    proof_post_quantum: bool
    custody_post_quantum_candidate: bool
    custody_qualification_status: str
    permissionless_disprove_safe: bool
    # Measured complete Spartan-WHIR verifier costs (off-chain DirectSparse DynamicInput control)
    garbled_circuit_nonfree_gates_measured: int
    garbled_circuit_ciphertext_mib_measured: float
    offchain_execute_seconds_measured: float
    offchain_garble_and_eval_seconds_measured: float
    multiround_pow_nonfree_gates_measured: int
    multiround_pow_ciphertext_gib_est: float
    # On-chain settlement graph footprint
    assertion_script_bytes: int
    assertion_counted_ops: int
    holding_script_bytes: int
    holding_counted_ops: int
    honest_path_total_vbytes: int
    dispute_path_total_vbytes: int
    # Fee estimates at 10 sat/vB and 50 sat/vB
    honest_fee_sats_10satvb: int
    honest_fee_sats_50satvb: int
    dispute_fee_sats_10satvb: int
    dispute_fee_sats_50satvb: int
    # Dispute deadlines and capital lockup
    min_dispute_window_blocks: int
    recommended_dispute_window_blocks: int
    min_capital_lockup_hours: float
    recommended_capital_lockup_hours: float
    principal_bond_ratio_note: str
    unresolved_obstacles: tuple[str, ...]


def build_bitvm3_whir_resource_study(fee_rates_sat_vb: tuple[int, int] = (10, 50)) -> dict:
    """Compute comparative resource, fee, deadline, and lockup model grounded in real WHIR measurements."""
    verifier = PinnedSpartanWhirVerifier()
    real_ok, real_errors, real_rec = verifier.load_and_audit_receipt()
    if not real_ok:
        raise RuntimeError(f"Real Spartan-WHIR verifier receipt audit failed: {real_errors}")
    mr_stream_ok, mr_stream_errors, mr_stream_rec = verifier.load_and_audit_multiround_streaming_receipt()
    if verifier.multiround_streaming_path.is_file() and not mr_stream_ok:
        raise RuntimeError(f"Multi-round streaming WHIR receipt audit failed: {mr_stream_errors}")
    perf_v2_ok, perf_v2_errors, perf_v2_rec = verifier.load_and_audit_streaming_perf_v2_receipt()
    if verifier.streaming_perf_v2_path.is_file() and not perf_v2_ok:
        raise RuntimeError(f"WHIR streaming perf v2 receipt audit failed: {perf_v2_errors}")
    sched_v3_ok, sched_v3_errors, sched_v3_rec = verifier.load_and_audit_operational_scheduling_v3_receipt()
    if verifier.operational_scheduling_v3_path.is_file() and not sched_v3_ok:
        raise RuntimeError(f"WHIR operational scheduling v3 receipt audit failed: {sched_v3_errors}")
    scale_v4_ok, scale_v4_errors, scale_v4_rec = verifier.load_and_audit_throughput_scaling_v4_receipt()
    if verifier.throughput_scaling_v4_path.is_file() and not scale_v4_ok:
        raise RuntimeError(f"WHIR throughput scaling v4 receipt audit failed: {scale_v4_errors}")
    accel_v5_ok, accel_v5_errors, accel_v5_rec = verifier.load_and_audit_acceleration_v5_receipt()
    if verifier.acceleration_v5_path.is_file() and not accel_v5_ok:
        raise RuntimeError(f"WHIR acceleration v5 receipt audit failed: {accel_v5_errors}")
    rec_v6_ok, rec_v6_errors, rec_v6_rec = verifier.load_and_audit_recursive_batch_v6_receipt()
    if verifier.recursive_batch_v6_path.is_file() and not rec_v6_ok:
        raise RuntimeError(f"WHIR recursive batch v6 receipt audit failed: {rec_v6_errors}")

    ctrl_dyn = real_rec["control_direct_sparse"]["dynamic_input_statement_digest"]
    mr_exec = real_rec["multiround_with_pow"]["execute_mode"]

    whir_gates = ctrl_dyn["nonfree_gates"]
    whir_mib = ctrl_dyn["garbled_ciphertext_mib"]
    whir_exec_s = ctrl_dyn["execute_mode_seconds"]
    whir_ge_s = ctrl_dyn["garble_and_evaluate_seconds"]
    mr_gates = mr_exec["nonfree_gates"]
    mr_gib = mr_exec["implied_halfgate_ciphertext_gib"]

    l80_standalone_vb = estimate_spend_vsize(2686, 8, 3, (56,) + (59,) * 7)
    r74_assert_vb = estimate_spend_vsize(3578, 8, 3, (56,) + (59,) * 7, (1, 32, 32, 1))
    r74_reserve_vb = estimate_spend_vsize(3573, 8, 3, (56,) + (59,) * 7, (32, 32, 1))
    r48_assert_vb = estimate_spend_vsize(2496, 9, 3, (56,) + (59,) * 8, (1, 32, 32, 1))

    lo_rate, hi_rate = fee_rates_sat_vb

    architectures = [
        IntegrationArchitectureCost(
            architecture_id="vanilla_bitvm3_whir_ecc",
            title="Vanilla BitVM3 + WHIR (Taproot NUMS + ECC presigned graph)",
            requires_soft_fork=False,
            proof_post_quantum=True,
            custody_post_quantum_candidate=False,
            custody_qualification_status="BLOCKED_UNDER_ECC_LOSS",
            permissionless_disprove_safe=False,
            garbled_circuit_nonfree_gates_measured=whir_gates,
            garbled_circuit_ciphertext_mib_measured=whir_mib,
            offchain_execute_seconds_measured=whir_exec_s,
            offchain_garble_and_eval_seconds_measured=whir_ge_s,
            multiround_pow_nonfree_gates_measured=mr_gates,
            multiround_pow_ciphertext_gib_est=mr_gib,
            assertion_script_bytes=78,
            assertion_counted_ops=5,
            holding_script_bytes=34,
            holding_counted_ops=1,
            honest_path_total_vbytes=154 + 175 + 165,
            dispute_path_total_vbytes=154 + 175 + 190,
            honest_fee_sats_10satvb=(154 + 175 + 165) * lo_rate,
            honest_fee_sats_50satvb=(154 + 175 + 165) * hi_rate,
            dispute_fee_sats_10satvb=(154 + 175 + 190) * lo_rate,
            dispute_fee_sats_50satvb=(154 + 175 + 190) * hi_rate,
            min_dispute_window_blocks=6,
            recommended_dispute_window_blocks=24,
            min_capital_lockup_hours=1.0,
            recommended_capital_lockup_hours=4.0,
            principal_bond_ratio_note="Requires claimant bond >= max disprove/CPFP fee + anti-griefing margin",
            unresolved_obstacles=(
                "ECC compromise breaks presigned Taproot payout/reclaim/claim authority and Taproot NUMS key path despite PQ WHIR proof",
                "Proof soundness alone does not establish transaction-binding custody safety (PQ-RACE-01/03)",
            ),
        ),
        IntegrationArchitectureCost(
            architecture_id="espressovm_monolithic_n74_whir",
            title="Monolithic EspressoVM-BitVM3 + WHIR (Reduced Dual-Pool 422 n=74 + L80 Holding)",
            requires_soft_fork=False,
            proof_post_quantum=True,
            custody_post_quantum_candidate=True,
            custody_qualification_status="UNVERIFIED",
            permissionless_disprove_safe=False,
            garbled_circuit_nonfree_gates_measured=whir_gates,
            garbled_circuit_ciphertext_mib_measured=whir_mib,
            offchain_execute_seconds_measured=whir_exec_s,
            offchain_garble_and_eval_seconds_measured=whir_ge_s,
            multiround_pow_nonfree_gates_measured=mr_gates,
            multiround_pow_ciphertext_gib_est=mr_gib,
            assertion_script_bytes=3578,
            assertion_counted_ops=199,
            holding_script_bytes=2686,
            holding_counted_ops=201,
            honest_path_total_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb,
            dispute_path_total_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb + 220,
            honest_fee_sats_10satvb=(154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb) * lo_rate,
            honest_fee_sats_50satvb=(154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb) * hi_rate,
            dispute_fee_sats_10satvb=(154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb + 220) * lo_rate,
            dispute_fee_sats_50satvb=(154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb + 220) * hi_rate,
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            min_capital_lockup_hours=4.0,
            recommended_capital_lockup_hours=24.0,
            principal_bond_ratio_note="Higher witness/fee floor (~4.2k vB graph); requires bond >= 3x congested-fee CPFP + multi-stage lockup",
            unresolved_obstacles=(
                "Remains UNVERIFIED: 8-position n=74 arrangement obligations are now Lean-checked conditionally, but full Core EvalScript refinement and concrete quantum QROM security remain open",
                "Pool shrinkage n=113->74 multiplies signing trials by ~52-68x (+5.7-6.1 bits), shifting expected L80-eq signing to ~12-19 s on RTX 5080 Laptop GPU and ~2.4-5.5 min on 20-thread SHA-NI CPU (missing tight CPU budgets), while L88-eq escalates to ~79 min on GPU and ~23.6 hours on CPU",
                "Permissioned-disprove dilemma: binding disprove destination with PQSB requires secret openings held by watcher(s); removing PQSB allows MEV/claimant front-running",
                "Shared recovery pool across assertion cases requires globally linearizable one-time disclosure authority",
                "Multi-block dispute windows (24-144 blocks) widen disclosure exposure without a concrete multi-block quantum security proof",
            ),
        ),
        IntegrationArchitectureCost(
            architecture_id="espressovm_monolithic_n48_whir",
            title="Monolithic EspressoVM-BitVM3 + WHIR (Reduced Dual-Pool 424 n=48 + L85 Holding)",
            requires_soft_fork=False,
            proof_post_quantum=True,
            custody_post_quantum_candidate=True,
            custody_qualification_status="UNVERIFIED",
            permissionless_disprove_safe=False,
            garbled_circuit_nonfree_gates_measured=whir_gates,
            garbled_circuit_ciphertext_mib_measured=whir_mib,
            offchain_execute_seconds_measured=whir_exec_s,
            offchain_garble_and_eval_seconds_measured=whir_ge_s,
            multiround_pow_nonfree_gates_measured=mr_gates,
            multiround_pow_ciphertext_gib_est=mr_gib,
            assertion_script_bytes=2496,
            assertion_counted_ops=201,
            holding_script_bytes=2036,
            holding_counted_ops=201,
            honest_path_total_vbytes=154 + r74_reserve_vb + r48_assert_vb + 1077,
            dispute_path_total_vbytes=154 + r74_reserve_vb + r48_assert_vb + 1077 + 220,
            honest_fee_sats_10satvb=(154 + r74_reserve_vb + r48_assert_vb + 1077) * lo_rate,
            honest_fee_sats_50satvb=(154 + r74_reserve_vb + r48_assert_vb + 1077) * hi_rate,
            dispute_fee_sats_10satvb=(154 + r74_reserve_vb + r48_assert_vb + 1077 + 220) * lo_rate,
            dispute_fee_sats_50satvb=(154 + r74_reserve_vb + r48_assert_vb + 1077 + 220) * hi_rate,
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            min_capital_lockup_hours=4.0,
            recommended_capital_lockup_hours=24.0,
            principal_bond_ratio_note="0 op headroom on assertion wrapper; ~2,293x signer work blowup makes L85-eq impractical within realistic dispute deadlines",
            unresolved_obstacles=(
                "0 remaining op headroom in assertion wrapper (201/201 ops)",
                "Severe pool shrinkage n=82->48 (~2,293x / +11.16 bits penalty) fails realistic dispute deadlines on measured local CPU (~5.6 days expected) and hits measured deadline failures; 9-position CUDA sm_120 kernel timed out",
                "Same UNVERIFIED cryptographic, disclosure-authority, and permissioned-disprove obstacles as n=74",
            ),
        ),
        IntegrationArchitectureCost(
            architecture_id="softfork_comparator_p2mr_shrincs_ctv_whir",
            title="Soft-Fork Research Comparator — P2MR + SHRINCS + Keyless Covenant (CTV/TXHASH) + WHIR",
            requires_soft_fork=True,
            proof_post_quantum=True,
            custody_post_quantum_candidate=True,
            custody_qualification_status="OUT_OF_STOCK_CONSENSUS_COMPARATOR",
            permissionless_disprove_safe=True,
            garbled_circuit_nonfree_gates_measured=whir_gates,
            garbled_circuit_ciphertext_mib_measured=whir_mib,
            offchain_execute_seconds_measured=whir_exec_s,
            offchain_garble_and_eval_seconds_measured=whir_ge_s,
            multiround_pow_nonfree_gates_measured=mr_gates,
            multiround_pow_ciphertext_gib_est=mr_gib,
            assertion_script_bytes=96,
            assertion_counted_ops=6,
            holding_script_bytes=68,
            holding_counted_ops=3,
            honest_path_total_vbytes=154 + 260 + 260,
            dispute_path_total_vbytes=154 + 260 + 220,
            honest_fee_sats_10satvb=(154 + 260 + 260) * lo_rate,
            honest_fee_sats_50satvb=(154 + 260 + 260) * hi_rate,
            dispute_fee_sats_10satvb=(154 + 260 + 220) * lo_rate,
            dispute_fee_sats_50satvb=(154 + 260 + 220) * hi_rate,
            min_dispute_window_blocks=6,
            recommended_dispute_window_blocks=24,
            min_capital_lockup_hours=1.0,
            recommended_capital_lockup_hours=4.0,
            principal_bond_ratio_note="Keyless covenant binds exact disprove destination permissionlessly; ~6.4x smaller on-chain footprint than EspressoVM stock consensus",
            unresolved_obstacles=(
                "Requires Bitcoin consensus soft fork (not deployable on stock Bitcoin Core 31.1)",
                "SHRINCS compact mode still requires durable monotonic signing state + stateless fallback audit (PQ-RACE-03)",
            ),
        ),
    ]

    # Deterministic policy conformance controls (honest, recovery, diverted, censored)
    policy = SettlementPolicy(
        policy_id="espressovm-bitvm3-whir-synthetic-v1",
        funded_outpoint=("11" * 32, 0),
        funded_amount_sats=300_000,
        funded_script_pubkey_hex="0020" + "aa" * 32,
        honest_beneficiary_spk_hex="0014" + "bb" * 20,
        recovery_beneficiary_spk_hex="0014" + "cc" * 20,
        expected_honest_payout_sats=270_000,
        expected_recovery_payout_sats=270_000,
        max_fee_sats=40_000,
        dispute_window_blocks=6,
    )
    whir_adapter = WHIRGarbledBitVM3Verifier()
    seed = "42" * 32
    honest_fix = build_synthetic_whir_fixture(policy, statement_id="claim-01", garbled_seed_hex=seed, honest=True)
    false_fix = build_synthetic_whir_fixture(policy, statement_id="claim-01", garbled_seed_hex=seed, honest=False)
    v_honest = whir_adapter.verify(honest_fix)
    v_false = whir_adapter.verify(false_fix)
    assert v_honest.accepted and v_honest.disprove_preimage_hex is None
    assert (not v_false.accepted) and v_false.disprove_preimage_hex is not None
    assert hashlib.sha256(bytes.fromhex(v_false.disprove_preimage_hex)).hexdigest() == v_false.disprove_hash_lock_hex

    honest_tx = TransactionCommitment(
        stage="terminal",
        branch="release",
        inputs=(policy.funded_outpoint,),
        outputs=((policy.expected_honest_payout_sats, policy.honest_beneficiary_spk_hex),),
        csv_delay_blocks=6,
        committed_script_sha256="aa" * 32,
        policy_digest=policy.digest(),
        tx_bytes_sha256="dd" * 32,
    )
    recovery_tx = TransactionCommitment(
        stage="terminal",
        branch="recovery",
        inputs=(policy.funded_outpoint,),
        outputs=((policy.expected_recovery_payout_sats, policy.recovery_beneficiary_spk_hex),),
        csv_delay_blocks=0,
        committed_script_sha256="aa" * 32,
        policy_digest=policy.digest(),
        tx_bytes_sha256="ee" * 32,
    )
    diverted_tx = TransactionCommitment(
        stage="terminal",
        branch="recovery",
        inputs=(policy.funded_outpoint,),
        outputs=((policy.expected_recovery_payout_sats, "0014" + "ff" * 20),),
        csv_delay_blocks=0,
        committed_script_sha256="aa" * 32,
        policy_digest=policy.digest(),
        tx_bytes_sha256="ff" * 32,
    )

    synthetic_controls = {
        "honest_whir_verdict": asdict(v_honest),
        "false_whir_verdict": asdict(v_false),
        "disprove_hash_lock_verified": (
            hashlib.sha256(bytes.fromhex(v_false.disprove_preimage_hex)).hexdigest() == v_false.disprove_hash_lock_hex
        ),
        "honest_settlement_outcome": asdict(
            evaluate_terminal_settlement(policy, honest_tx, is_honest_claim=True, confirmed=True)
        ),
        "recovery_settlement_outcome": asdict(
            evaluate_terminal_settlement(policy, recovery_tx, is_honest_claim=False, confirmed=True)
        ),
        "diverted_negative_control": asdict(
            evaluate_terminal_settlement(policy, diverted_tx, is_honest_claim=False, confirmed=True)
        ),
        "censored_honest_control": asdict(
            evaluate_terminal_settlement(policy, honest_tx, is_honest_claim=True, confirmed=False, censored=True)
        ),
    }

    return {
        "schema": "espressovm-bitvm3-whir-study-v7",
        "tranche": "EspressoVM-16",
        "scope": (
            "EspressoVM-16 BitVM3 + WHIR study grounded in actual generated Spartan-WHIR proof verification, "
            "64 MiB streaming GarbleMode + EvaluateMode, multi-claim throughput scaling across K=1..32, "
            "AES-NI/AVX-512 SIMD + zero-allocation recycled ring + MultiGarble<4> acceleration, and "
            "executed binary-tree + monolithic batched Spartan-WHIR across K=32..8,192 at measured 80/100/120-bit "
            "security (explicitly separated from projected 128-bit widened-digest and in-circuit IVC bounds) "
            "against pinned whir-bitvm@c2060240 (GPL-3.0-only, invoked externally), strictly preserving "
            "independent per-claim garbling domains and separating off-chain proof verification from on-chain "
            "Bitcoin Core 31.1 settlement enforcement."
        ),
        "real_whir_verifier_execution": real_rec,
        "multiround_streaming_garble_and_evaluate": mr_stream_rec if mr_stream_ok else None,
        "streaming_perf_v2_backpressure_and_stages": perf_v2_rec if perf_v2_ok else None,
        "operational_scheduling_v3": sched_v3_rec if sched_v3_ok else None,
        "throughput_scaling_v4": scale_v4_rec if scale_v4_ok else None,
        "acceleration_v5": accel_v5_rec if accel_v5_ok else None,
        "recursive_batch_v6": rec_v6_rec if rec_v6_ok else None,
        "offchain_vs_onchain_boundary": real_rec["scope_separation"],
        "verifier_zoo_historical_comparator": VERIFIER_ZOO_EMPIRICAL_PRIMITIVES,
        "architectures": [asdict(a) for a in architectures],
        "architecture_comparison_detailed": build_architecture_comparison(watcher_count=3),
        "stock_consensus_dilemma": {
            "name": "Permissionless-Disprove vs Post-Quantum Covenant Binding Dilemma",
            "statement": (
                "Under stock Bitcoin consensus without covenants (CTV/TXHASH), a BitVM3 disprove leaf "
                "using only SHA256(reject_label) EQUALVERIFY allows any mempool observer or the malicious "
                "claimant to front-run and steal the recovery output. Gating the disprove leaf with PQSB "
                "restores output binding without ECC, but makes slashing permissioned to the secret opening "
                "holder and requires squeezing a dual-pool wrapper under the 201-op / 3,600-byte frontier."
            ),
        },
        "synthetic_controls": synthetic_controls,
    }
