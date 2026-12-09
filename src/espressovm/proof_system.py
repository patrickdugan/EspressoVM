"""Interface 7: Pluggable proof-system verification and BitVM3 + WHIR integration study.

Models:
1. Pluggable ProofVerifier interface supporting Groth16 (BitVM2 ECC comparator),
   BitVM3 half-gates Garbled Circuit verifier, and hash-based WHIR verifier.
2. Empirical resource & cost model grounded in pinned BitVMArena Verifier Zoo
   measurements (ZOO-GARBLING-01, BitVMArena@17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c,
   hosted run 48227378334) and EspressoVM-01..08 Script accounting.
3. Explicit compatibility & custody analysis contrasting:
   - Vanilla BitVM3 (ECC Taproot NUMS + WHIR): proof is PQ, custody is NOT PQ.
   - Monolithic EspressoVM-BitVM3 (reduced dual-pool P2WSH + WHIR): fits stock
     consensus only at reduced pools (UNVERIFIED) with signer-work penalty.
   - Decoupled EspressoVM-BitVM3 (hash-lock disprove + standalone L80/L88 holding):
     identifies the stock-consensus permissionless-disprove vs covenant-binding dilemma.
   - Hypothetical Soft-Fork Comparator (P2MR + SHRINCS + CTV/TXHASH + WHIR).

All proof fixtures are owned synthetic public fixtures; no real keys or funds.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
import hashlib
import math

from .accounting import estimate_spend_vsize
from .policy import SettlementPolicy, TransactionCommitment, evaluate_terminal_settlement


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
    """Owned synthetic proof witness for deterministic positive/negative tests."""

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
            post_quantum_sound=False,
            disprove_preimage_hex=None if ok else reject.hex(),
            disprove_hash_lock_hex=h_lock,
            reason="honest_groth16_synthetic" if ok else "false_claim_disprove_chunk_triggered",
        )


class WHIRGarbledBitVM3Verifier(ProofVerifier):
    """Hash-based WHIR + BitVM3 half-gates garbled-circuit verifier abstraction.

    The prover commits to a WHIR Reed-Solomon proximity proof (Poseidon2/SHA256
    Merkle openings + folding rounds). Off-chain, the verifier evaluates the
    garbled WHIR verifier circuit on the claim's input labels.
    - Valid proof -> outputs `accept_label` (does NOT reveal `reject_label`).
    - Invalid proof -> outputs `reject_label`, whose SHA256 matches the on-chain
      disprove hash-lock commitment fixed at setup!
    """

    name = "whir_garbled_bitvm3"
    post_quantum_sound = True

    def _labels(self, statement: ProofStatement, garbled_seed_hex: str) -> tuple[bytes, bytes]:
        seed = bytes.fromhex(garbled_seed_hex)
        # Domain-separated by statement_id AND immutable policy_digest to prevent cross-vault replay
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
        # Synthetic hash-based WHIR consistency checks:
        # 1. Statement root match
        # 2. Non-empty Merkle opening matching deterministic domain leaf
        # 3. Non-empty folding evaluations summing to non-zero folding checksum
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
    folding = (100, 100, 50, 7) if honest else (100, 100, 50, 8)  # 257 mod 257 == 0 when honest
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


# Empirical measurements pinned from BitVMArena ZOO-GARBLING-01
# (BitVMArena@17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c, hosted run 48227378334)
VERIFIER_ZOO_EMPIRICAL_PRIMITIVES = {
    "source_repository": "https://github.com/patrickdugan/BitVMArena",
    "source_branch": "research/verifier-zoo-20261208",
    "source_commit": "17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c",
    "hosted_run_id": 48227378334,
    "scope_note": "Single-invocation public shard1_cpu measurements; summed figures are separate local component costs, not a whole-verifier funded setup.",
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
    # Off-chain WHIR garbled circuit cost (parameterized from ZOO-GARBLING-01)
    garbled_circuit_nonfree_gates_est: int
    garbled_circuit_ciphertext_mib: float
    offchain_garble_seconds_est: float
    offchain_eval_seconds_est: float
    # On-chain settlement graph footprint (funding -> assertion -> release/disprove -> holding -> terminal)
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
    """Compute comparative resource, fee, deadline, and lockup model for BitVM3 + WHIR + EspressoVM."""
    # Illustrative composite WHIR verifier step budget (sum of measured Verifier Zoo primitives:
    # 16 folding rounds + 32 Merkle openings + 24 Poseidon2 W16 + 16 Poseidon2 W24 + 8 quintic + 40 ROM steps)
    # Explicitly labeled as an analytical projection from measured single-primitive costs.
    p = VERIFIER_ZOO_EMPIRICAL_PRIMITIVES["primitives"]
    whir_gates = (
        16 * p["whir_folding"]["nonfree_gates"]
        + 32 * p["merkle_opening"]["nonfree_gates"]
        + 24 * p["poseidon2_w16"]["nonfree_gates"]
        + 16 * p["poseidon2_w24"]["nonfree_gates"]
        + 8 * p["quintic_arithmetic"]["nonfree_gates"]
        + 40 * p["rom_pinned_vm_step"]["nonfree_gates"]
    )
    whir_bytes = (
        16 * p["whir_folding"]["actual_bytes"]
        + 32 * p["merkle_opening"]["actual_bytes"]
        + 24 * p["poseidon2_w16"]["actual_bytes"]
        + 16 * p["poseidon2_w24"]["actual_bytes"]
        + 8 * p["quintic_arithmetic"]["actual_bytes"]
        + 40 * p["rom_pinned_vm_step"]["actual_bytes"]
    )
    whir_garble_s = round(
        16 * p["whir_folding"]["garble_s"]
        + 32 * p["merkle_opening"]["garble_s"]
        + 24 * p["poseidon2_w16"]["garble_s"]
        + 16 * p["poseidon2_w24"]["garble_s"]
        + 8 * p["quintic_arithmetic"]["garble_s"]
        + 40 * p["rom_pinned_vm_step"]["garble_s"],
        2,
    )
    whir_eval_s = round(
        16 * p["whir_folding"]["eval_s"]
        + 32 * p["merkle_opening"]["eval_s"]
        + 24 * p["poseidon2_w16"]["eval_s"]
        + 16 * p["poseidon2_w24"]["eval_s"]
        + 8 * p["quintic_arithmetic"]["eval_s"]
        + 40 * p["rom_pinned_vm_step"]["eval_s"],
        2,
    )
    whir_mib = round(whir_bytes / (1024 * 1024), 2)

    # On-chain vsize components:
    # Funding tx (1-in 1-out P2WSH/P2TR): ~154 vB
    # Standalone L80 grouped-tag P2WSH spend (n=113, h=8, 2686 B): ~1192 vB
    # Reduced dual-pool reserve/assertion spend (n=74, h=8, 3578 B): ~1445 vB
    # Taproot NUMS BitVM3 spend: ~165 vB per hop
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
            garbled_circuit_nonfree_gates_est=whir_gates,
            garbled_circuit_ciphertext_mib=whir_mib,
            offchain_garble_seconds_est=whir_garble_s,
            offchain_eval_seconds_est=whir_eval_s,
            assertion_script_bytes=78,
            assertion_counted_ops=5,
            holding_script_bytes=34,
            holding_counted_ops=1,
            honest_path_total_vbytes=154 + 175 + 165,  # fund + claim + payout
            dispute_path_total_vbytes=154 + 175 + 190,  # fund + claim + disprove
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
                "ECC compromise breaks presigned Taproot payout/reclaim/claim authority despite PQ WHIR proof",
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
            garbled_circuit_nonfree_gates_est=whir_gates,
            garbled_circuit_ciphertext_mib=whir_mib,
            offchain_garble_seconds_est=whir_garble_s,
            offchain_eval_seconds_est=whir_eval_s,
            assertion_script_bytes=3578,
            assertion_counted_ops=199,
            holding_script_bytes=2686,
            holding_counted_ops=201,
            honest_path_total_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb,
            dispute_path_total_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb + 220,  # +CPFP anchor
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
                "All 6 reduced dual-pool wrappers remain UNVERIFIED (no Lean arrangement proof for n=74, no full Script refinement)",
                "Pool shrinkage n=113->74 imposes ~5-6 bits (~35-70x) extra signing work per spend",
                "Permissioned-disprove dilemma: binding disprove destination with PQSB requires secret openings held by watcher(s); removing PQSB allows MEV/claimant front-running",
                "Shared recovery pool across assertion cases requires globally linearizable one-time disclosure authority",
                "Long-duration dispute exposure (24-144 blocks) weakens short-window mempool forgery assumptions",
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
            garbled_circuit_nonfree_gates_est=whir_gates,
            garbled_circuit_ciphertext_mib=whir_mib,
            offchain_garble_seconds_est=whir_garble_s,
            offchain_eval_seconds_est=whir_eval_s,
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
            principal_bond_ratio_note="0 op headroom on assertion wrapper; extreme n=48 signer work penalty (>7 bits / >150x)",
            unresolved_obstacles=(
                "0 remaining op headroom in assertion wrapper (201/201 ops)",
                "Severe pool shrinkage n=82->48 (>7 bits falling-factorial + kept-rate penalty) threatens signing liveness within dispute deadlines",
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
            garbled_circuit_nonfree_gates_est=whir_gates,
            garbled_circuit_ciphertext_mib=whir_mib,
            offchain_garble_seconds_est=whir_garble_s,
            offchain_eval_seconds_est=whir_eval_s,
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
            principal_bond_ratio_note="Keyless covenant binds exact disprove destination permissionlessly; ~6.5x smaller on-chain footprint than EspressoVM stock consensus",
            unresolved_obstacles=(
                "Requires Bitcoin consensus soft fork (not deployable on stock Bitcoin Core 31.1)",
                "SHRINCS compact mode still requires durable monotonic signing state + stateless fallback audit (PQ-RACE-03)",
            ),
        ),
    ]

    # Run deterministic synthetic positive/negative verification checks across both verifiers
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
    whir = WHIRGarbledBitVM3Verifier()
    seed = "42" * 32
    honest_fix = build_synthetic_whir_fixture(policy, statement_id="claim-01", garbled_seed_hex=seed, honest=True)
    false_fix = build_synthetic_whir_fixture(policy, statement_id="claim-01", garbled_seed_hex=seed, honest=False)
    v_honest = whir.verify(honest_fix)
    v_false = whir.verify(false_fix)
    assert v_honest.accepted and v_honest.disprove_preimage_hex is None
    assert (not v_false.accepted) and v_false.disprove_preimage_hex is not None
    assert hashlib.sha256(bytes.fromhex(v_false.disprove_preimage_hex)).hexdigest() == v_false.disprove_hash_lock_hex

    # Evaluate policy conformance across honest completion, false-claim recovery, and tampered diversion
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
        "schema": "espressovm-bitvm3-whir-study-v1",
        "scope": "BitVM3 + WHIR compatibility study with Verifier Zoo empirical primitive costs and owned synthetic fixtures",
        "verifier_zoo_reference": VERIFIER_ZOO_EMPIRICAL_PRIMITIVES,
        "composite_whir_projection": {
            "nonfree_gates": whir_gates,
            "ciphertext_bytes": whir_bytes,
            "ciphertext_mib": whir_mib,
            "garble_seconds_est": whir_garble_s,
            "eval_seconds_est": whir_eval_s,
            "projection_caveat": "Linear sum of measured ZOO-GARBLING-01 local primitives; not a measured whole-verifier setup",
        },
        "architectures": [asdict(a) for a in architectures],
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
