"""TL-ESPRESSO-01 Section 3: UTXORef Participant & Guardian Multisignature Compatibility Study.

Resolves empirically (static accounting + real Bitcoin Core 31.1 regtest `-acceptnonstdtxn=0`
execution with pinned EspressoSystems/PQSB@3580b122) whether UTXORef V2's participant and
guardian authorization policy can be represented by an Espresso PQSB SegWit construction
within stock Bitcoin's standard transaction limits.

Key safety boundary:
- Exports ONLY aggregate metrics, script/witness geometry, signing latency, and public digests.
- NEVER exports private keys, commitment openings, or signed raw transactions.
- Retains all qualification flags as false / UNVERIFIED.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import time

from .accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_P2WSH_WITNESS_ITEM_BYTES,
    MAX_P2WSH_WITNESS_ITEMS,
    MAX_SCRIPT_OPS_CONSENSUS,
    REDUCED_SIX_WRAPPERS,
    TAGS_PROFILES,
    estimate_spend_vsize,
    fits_standard_p2wsh,
    tag_budget,
    wrapped_budget,
)
from .authorization import compute_classical_bound, compute_quantum_estimate
from .regtest import (
    IsolatedRegtestNode,
    _bind_lock_to_wrapper,
    _build_dual_pool_reserve_script,
    _make_lamport_branch_pair,
    _solve_lock_python,
    verify_pinned_pqsb,
)

# Stock Bitcoin Core standardness & consensus constants
MAX_STANDARD_TX_WEIGHT = 400_000
MAX_TAPROOT_SIGOPS_BUDGET_BASE = 50

OP_0 = 0x00
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_DROP = 0x75
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKSEQUENCEVERIFY = 0xB2


def count_bitcoin_script_ops(script: bytes) -> int:
    """Count non-push opcodes including Bitcoin consensus OP_CHECKMULTISIG[VERIFY] key-count surcharge.

    In Bitcoin Core `EvalScript` (`src/script/interpreter.cpp`), every opcode > OP_16 (0x60)
    increments `nOpCount` by 1, and `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` additionally
    increments `nOpCount` by `nKeysCount` (the small integer pushed immediately prior).
    """
    i = 0
    ops = 0
    prev_small_int: int | None = None
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == 0x00:
            prev_small_int = 0
        elif 1 <= op <= 75:
            i += op
            prev_small_int = None
        elif op == 76:
            ln = script[i]
            i += 1 + ln
            prev_small_int = None
        elif op == 77:
            ln = int.from_bytes(script[i : i + 2], "little")
            i += 2 + ln
            prev_small_int = None
        elif op == 78:
            ln = int.from_bytes(script[i : i + 4], "little")
            i += 4 + ln
            prev_small_int = None
        elif 0x51 <= op <= 0x60:
            prev_small_int = op - 0x50
        elif op > 0x60:
            ops += 1
            if op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY) and prev_small_int is not None:
                ops += prev_small_int
            prev_small_int = None
        else:
            prev_small_int = None
    return ops


@dataclass(frozen=True)
class MultisigCandidateEval:
    candidate_id: str
    category: str
    description: str
    script_type: str
    script_bytes: int
    counted_ops: int
    witness_stack_items: int
    max_witness_item_bytes: int
    estimated_spend_vsize: int
    fits_standard_p2wsh_3600b: bool
    fits_consensus_201_ops: bool
    fits_standard_100_witness_items: bool
    fits_standard_relay: bool
    bitcoin_enforced_approvals: tuple[str, ...]
    coordinator_dependent_approvals: tuple[str, ...]
    one_time_pqsb_constraint: bool
    preserves_utxoref_full_quorum_15: bool
    recovery_behavior: str
    signing_latency_model: str
    verdict: str
    rejection_reasons: tuple[str, ...]


def _utxoref_taproot_quorum_bytes_ops(num_guardians: int, with_binding_prefix: bool = True) -> tuple[int, int]:
    # Mirrors UTXO-Ref/bitvm3/utxo_referee/utxoref_v2_guardian_quorum_reserve.js:
    # [34B binding prefix (OP_PUSH32 + 32B + OP_DROP)] + 33B op + CHECKSIGVERIFY +
    # N*(33B guardian + CHECKSIG/CHECKSIGADD) + 1B threshold + OP_NUMEQUAL
    prefix_b = 34 if with_binding_prefix else 0
    prefix_ops = 1 if with_binding_prefix else 0
    script_b = prefix_b + 34 + num_guardians * 34 + 2
    ops = prefix_ops + 1 + num_guardians + 1
    return script_b, ops


def evaluate_multisig_compatibility_matrix() -> dict:
    """Deterministic static compatibility study across all 4 required architecture classes."""
    rows: list[MultisigCandidateEval] = []

    # ------------------------------------------------------------------
    # Class 1: Existing conventional multisignature / Taproot baselines
    # ------------------------------------------------------------------
    rows.append(
        MultisigCandidateEval(
            candidate_id="baseline_utxoref_taproot_v2_op_guardian",
            category="conventional_multisig_baseline",
            description="Existing UTXORef taproot_reserve_vault.js (NUMS P2TR: operator+guardian leaf, operator+CSV recovery)",
            script_type="p2tr",
            script_bytes=68,
            counted_ops=2,
            witness_stack_items=4,
            max_witness_item_bytes=68,
            estimated_spend_vsize=142,
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=True,
            fits_standard_100_witness_items=True,
            fits_standard_relay=True,
            bitcoin_enforced_approvals=(
                "operator BIP-340 Schnorr signature",
                "guardian BIP-340 Schnorr signature",
                "NUMS key-path elimination",
                "2016-block CSV recovery delay",
            ),
            coordinator_dependent_approvals=(
                "off-chain state checkpoint / reserve freshness review before guardian signs",
            ),
            one_time_pqsb_constraint=False,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="Operator-only recovery leaf spendable after 2,016-block CSV; supports RBF and retries freely.",
            signing_latency_model="<1 ms CPU (2 BIP-340 signatures); zero nonce grinding.",
            verdict="PASS_CLASSICAL_BASELINE",
            rejection_reasons=(),
        )
    )

    for m, n in ((2, 3), (3, 5), (5, 7), (10, 15)):
        sb, ops = _utxoref_taproot_quorum_bytes_ops(n, with_binding_prefix=True)
        # Witness: 1 op sig + m guardian sigs + (n-m) empty + script + 65B control block
        wit_items = 1 + n + 2
        wit_bytes = 65 * (1 + m) + (n - m) + sb + 65 + 8
        est_vb = (4 * (4 + 1 + 41 + 1 + 8 + 35 + 4) + wit_bytes + 3) // 4
        rows.append(
            MultisigCandidateEval(
                candidate_id=f"baseline_utxoref_taproot_quorum_{m}of{n}",
                category="conventional_multisig_baseline",
                description=f"Existing UTXORef utxoref_v2_guardian_quorum_reserve.js (NUMS P2TR: operator + {m}-of-{n} OP_CHECKSIGADD + CSV)",
                script_type="p2tr",
                script_bytes=sb,
                counted_ops=ops,
                witness_stack_items=wit_items,
                max_witness_item_bytes=max(65, sb),
                estimated_spend_vsize=est_vb,
                fits_standard_p2wsh_3600b=True,
                fits_consensus_201_ops=True,
                fits_standard_100_witness_items=True,
                fits_standard_relay=True,
                bitcoin_enforced_approvals=(
                    "operator/challenger BIP-340 Schnorr signature",
                    f"{m}-of-{n} independent guardian BIP-340 signatures via OP_CHECKSIGADD",
                    "32-byte graphHash binding prefix",
                    "separate refund-key CSV recovery leaf",
                ),
                coordinator_dependent_approvals=(
                    "independent off-chain policy verification before each guardian signs",
                ),
                one_time_pqsb_constraint=False,
                preserves_utxoref_full_quorum_15=(n == 15),
                recovery_behavior="Dedicated refund key via CSV recovery leaf; unlimited RBF/CPFP retries (classical secp256k1 only).",
                signing_latency_model=f"<{1 + m} ms CPU ({1 + m} BIP-340 signatures); zero nonce grinding.",
                verdict="PASS_CLASSICAL_BASELINE",
                rejection_reasons=(),
            )
        )

    rows.append(
        MultisigCandidateEval(
            candidate_id="baseline_p2wsh_2of3_csv",
            category="conventional_multisig_baseline",
            description="Conventional SegWit v0 P2WSH 2-of-3 OP_CHECKMULTISIG with OP_ELSE CSV recovery",
            script_type="p2wsh",
            script_bytes=149,
            counted_ops=10,  # IF(1) + CHECKMULTISIG(1+3) + ELSE(1) + CSV(1) + DROP(1) + CHECKSIG(1) + ENDIF(1)
            witness_stack_items=5,  # 0, sig1, sig2, 1, script
            max_witness_item_bytes=73,
            estimated_spend_vsize=155,
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=True,
            fits_standard_100_witness_items=True,
            fits_standard_relay=True,
            bitcoin_enforced_approvals=("2-of-3 classical ECDSA signatures", "CSV recovery branch"),
            coordinator_dependent_approvals=("off-chain transaction proposal review prior to signing",),
            one_time_pqsb_constraint=False,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="OP_ELSE CSV recovery path; unlimited retries and RBF.",
            signing_latency_model="<2 ms CPU (2 ECDSA signatures).",
            verdict="PASS_CLASSICAL_BASELINE",
            rejection_reasons=(),
        )
    )

    # ------------------------------------------------------------------
    # Class 2: Inline composition of participant approvals + Espresso PQSB
    # ------------------------------------------------------------------
    l80_bytes, l80_ops = tag_budget(8, 113, "AllBlCllllf", "422")  # 2686 B, 201 ops
    assert (l80_bytes, l80_ops) == (2686, 201)

    rows.append(
        MultisigCandidateEval(
            candidate_id="inline_published_pqsb_l80_plus_1_guardian",
            category="inline_participant_plus_espresso",
            description="Published PQSB L80 (422, n=113) + 1 classical guardian OP_CHECKSIGVERIFY inside one P2WSH",
            script_type="p2wsh",
            script_bytes=l80_bytes + 35,
            counted_ops=l80_ops + 1,  # 202 > 201
            witness_stack_items=46,
            max_witness_item_bytes=73,
            estimated_spend_vsize=estimate_spend_vsize(l80_bytes + 35, 8, 3, (56,) + (59,) * 7, (73,)),
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=False,
            fits_standard_100_witness_items=True,
            fits_standard_relay=False,
            bitcoin_enforced_approvals=(),
            coordinator_dependent_approvals=(),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="UNSPENDABLE: rejected by Bitcoin consensus (202 > 201 counted opcodes).",
            signing_latency_model="N/A — consensus invalid.",
            verdict="REJECT_CONSENSUS_OP_LIMIT",
            rejection_reasons=("counted_ops=202 exceeds MAX_SCRIPT_OPS_CONSENSUS=201",),
        )
    )

    rows.append(
        MultisigCandidateEval(
            candidate_id="inline_published_pqsb_l80_plus_2of3_multisig",
            category="inline_participant_plus_espresso",
            description="Published PQSB L80 (422, n=113) + classical 2-of-3 OP_CHECKMULTISIG inside one P2WSH",
            script_type="p2wsh",
            script_bytes=l80_bytes + 106,  # OP_VERIFY + OP_2 + 3*34 + OP_3 + OP_CHECKMULTISIG
            counted_ops=l80_ops + 5,  # VERIFY(1) + CHECKMULTISIG(1+3) = 206 > 201
            witness_stack_items=48,
            max_witness_item_bytes=73,
            estimated_spend_vsize=estimate_spend_vsize(l80_bytes + 106, 8, 3, (56,) + (59,) * 7, (0, 73, 73)),
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=False,
            fits_standard_100_witness_items=True,
            fits_standard_relay=False,
            bitcoin_enforced_approvals=(),
            coordinator_dependent_approvals=(),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="UNSPENDABLE: rejected by Bitcoin consensus (206 > 201 counted opcodes).",
            signing_latency_model="N/A — consensus invalid.",
            verdict="REJECT_CONSENSUS_OP_LIMIT",
            rejection_reasons=("counted_ops=206 exceeds MAX_SCRIPT_OPS_CONSENSUS=201",),
        )
    )

    n74_bytes, n74_ops = tag_budget(8, 74, "AllBlCllllf", "422")  # 1867 B, 182 ops
    rows.append(
        MultisigCandidateEval(
            candidate_id="inline_2of2_pure_pqsb_reduced_n74",
            category="inline_participant_plus_espresso",
            description="True 2-of-2 all-PQSB (two sequential reduced n=74 pools) inside one P2WSH",
            script_type="p2wsh",
            script_bytes=2 * n74_bytes + 1,  # 3,735 B > 3,600 B
            counted_ops=2 * n74_ops + 1,  # 365 > 201
            witness_stack_items=89,
            max_witness_item_bytes=73,
            estimated_spend_vsize=2 * estimate_spend_vsize(n74_bytes, 8, 3, (56,) + (59,) * 7),
            fits_standard_p2wsh_3600b=False,
            fits_consensus_201_ops=False,
            fits_standard_100_witness_items=True,
            fits_standard_relay=False,
            bitcoin_enforced_approvals=(),
            coordinator_dependent_approvals=(),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="UNSPENDABLE: exceeds both 3,600 B P2WSH policy and 201 op consensus limit.",
            signing_latency_model="N/A — consensus and policy invalid; joint grinding would also square search space.",
            verdict="REJECT_SCRIPT_AND_OP_LIMITS",
            rejection_reasons=(
                f"script_bytes={2 * n74_bytes + 1} exceeds MAX_P2WSH_SCRIPT_BYTES=3600",
                f"counted_ops={2 * n74_ops + 1} exceeds MAX_SCRIPT_OPS_CONSENSUS=201",
            ),
        )
    )

    # Single reduced PQSB (n=74) + classical 2-of-3 OP_CHECKMULTISIG (FEASIBLE IN SCRIPT, WITH SEVERE TRADEOFFS)
    # Append: OP_VERIFY(1) + OP_2(1) + 3*(1+33) + OP_3(1) + OP_CHECKMULTISIG(1) = +106 B, +5 ops (VERIFY + 1 + 3 keys)
    hybrid_2of3_bytes = n74_bytes + 106
    hybrid_2of3_ops = n74_ops + 5
    rows.append(
        MultisigCandidateEval(
            candidate_id="inline_reduced_pqsb_n74_plus_2of3_classical",
            category="inline_participant_plus_espresso",
            description="Single reduced PQSB (422, n=74) + classical 2-of-3 OP_CHECKMULTISIG inside one P2WSH (no PQ recovery branch)",
            script_type="p2wsh",
            script_bytes=hybrid_2of3_bytes,
            counted_ops=hybrid_2of3_ops,
            witness_stack_items=48,  # 44 PQSB + 3 (OP_0, sig1, sig2) + script
            max_witness_item_bytes=73,
            estimated_spend_vsize=estimate_spend_vsize(hybrid_2of3_bytes, 8, 3, (56,) + (59,) * 7, (0, 73, 73)),
            fits_standard_p2wsh_3600b=hybrid_2of3_bytes <= MAX_P2WSH_SCRIPT_BYTES,
            fits_consensus_201_ops=hybrid_2of3_ops <= MAX_SCRIPT_OPS_CONSENSUS,
            fits_standard_100_witness_items=True,
            fits_standard_relay=fits_standard_p2wsh(hybrid_2of3_bytes, hybrid_2of3_ops),
            bitcoin_enforced_approvals=(
                "reduced n=74 Espresso PQSB opening + tag/distance checks",
                "2-of-3 classical ECDSA signatures bound to exact BIP-143 sighash",
            ),
            coordinator_dependent_approvals=(
                "grind-before-sign ordering: PQSB provider must grind (nLockTime, nSequence) first without disclosing witness, then collect 2-of-3 ECDSA sigs, then atomically reserve+disclose PQSB witness",
                "one-time PQSB reservation ledger (any post-disclosure retry/RBF is forbidden)",
            ),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior=(
                "No room for a second PQSB recovery pool (adding a 2nd n=74 pool pushes bytes to 3,679 B > 3,600 B). "
                "Adding a classical-only CSV recovery branch breaks post-quantum at-rest custody. RBF forbidden after disclosure; CPFP only."
            ),
            signing_latency_model="2^33.55 expected trials (68.2x penalty vs published n=113) + 2 ECDSA sigs AFTER grinding finishes.",
            verdict="CONDITIONAL_SMALL_QUORUM_ONLY_REDUCED_SECURITY_AND_NO_PQ_RECOVERY",
            rejection_reasons=(
                "68.2x signing-work penalty from shrinking n=113->74 (UNVERIFIED)",
                "BIP-143 coupling prevents classical pre-signing before PQSB grinding",
                "cannot fit UTXORef 15-guardian quorum or PQ recovery branch",
            ),
        )
    )

    # Single reduced PQSB (n=74) + operator + 10-of-15 guardians + CSV recovery
    # OP_IF(1) + PQSB_n74 + OP_VERIFY(1) + op_pk CHECKSIGVERIFY(34B,1op) + 10-of-15 CHECKMULTISIG(513B,16ops)
    # + OP_ELSE(1) + csv(3B) CSV(1) DROP(1) pk(34B) CHECKSIG(1) + OP_ENDIF(1)
    hybrid_15_bytes = n74_bytes + 1 + 1 + 34 + 513 + 1 + 3 + 1 + 1 + 34 + 1 + 1
    hybrid_15_ops = n74_ops + 1 + 1 + 1 + 16 + 1 + 1 + 1 + 1 + 1  # 182 + 24 = 206 > 201
    rows.append(
        MultisigCandidateEval(
            candidate_id="inline_reduced_pqsb_n74_plus_10of15_quorum_csv",
            category="inline_participant_plus_espresso",
            description="Single reduced PQSB (422, n=74) + operator + 10-of-15 classical guardians + CSV recovery in one P2WSH",
            script_type="p2wsh",
            script_bytes=hybrid_15_bytes,
            counted_ops=hybrid_15_ops,
            witness_stack_items=58,
            max_witness_item_bytes=73,
            estimated_spend_vsize=estimate_spend_vsize(
                hybrid_15_bytes, 8, 3, (56,) + (59,) * 7, (0,) + (73,) * 11 + (1,)
            ),
            fits_standard_p2wsh_3600b=hybrid_15_bytes <= MAX_P2WSH_SCRIPT_BYTES,
            fits_consensus_201_ops=False,
            fits_standard_100_witness_items=True,
            fits_standard_relay=False,
            bitcoin_enforced_approvals=(),
            coordinator_dependent_approvals=(),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="UNSPENDABLE: exceeds 201 counted opcode consensus limit.",
            signing_latency_model="N/A — consensus invalid.",
            verdict="REJECT_CONSENSUS_OP_LIMIT",
            rejection_reasons=(f"counted_ops={hybrid_15_ops} exceeds MAX_SCRIPT_OPS_CONSENSUS=201",),
        )
    )

    # ------------------------------------------------------------------
    # Class 3: Existing reduced dual-pool EspressoVM wrappers
    # ------------------------------------------------------------------
    for wrapper_kind, layout_name, n_pool, h_pos, schedule, joins, cap in REDUCED_SIX_WRAPPERS:
        inner_b, inner_ops = tag_budget(h_pos, n_pool, schedule, joins)
        w_bytes, w_ops = wrapped_budget(n_pool, (inner_b, inner_ops), wrapper_kind)
        w_items = 1 + len(joins) + 5 * h_pos + (4 if wrapper_kind == "assertion" else 3) + 1
        t_lengths = (56,) + (59,) * (h_pos - 1)
        c_bound = compute_classical_bound(t_lengths, cap)
        q_est = compute_quantum_estimate(c_bound)
        rows.append(
            MultisigCandidateEval(
                candidate_id=f"espressovm_wrapper_{wrapper_kind}_{layout_name}",
                category="reduced_dual_pool_espressovm_wrapper",
                description=(
                    f"Existing EspressoVM dual-pool {wrapper_kind} wrapper ({layout_name}: n={n_pool}, h={h_pos}, "
                    f"joins={joins}, cap={cap}) — 2-branch OR (disjunction), not M-of-N multisig"
                ),
                script_type="p2wsh",
                script_bytes=w_bytes,
                counted_ops=w_ops,
                witness_stack_items=w_items,
                max_witness_item_bytes=73,
                estimated_spend_vsize=estimate_spend_vsize(w_bytes, h_pos, len(joins), t_lengths, (32, 32, 1)),
                fits_standard_p2wsh_3600b=w_bytes <= MAX_P2WSH_SCRIPT_BYTES,
                fits_consensus_201_ops=w_ops <= MAX_SCRIPT_OPS_CONSENSUS,
                fits_standard_100_witness_items=w_items <= MAX_P2WSH_WITNESS_ITEMS,
                fits_standard_relay=fits_standard_p2wsh(w_bytes, w_ops) and w_items <= MAX_P2WSH_WITNESS_ITEMS,
                bitcoin_enforced_approvals=(
                    f"selected branch PQSB n={n_pool} commitment pool + tag/distance checks",
                    "hash-lock preimages (reserve A/B or assertion recovery) OR CSV delay (assertion release)",
                ),
                coordinator_dependent_approvals=(
                    "participant/guardian M-of-N approvals (cannot fit inside remaining 0..6 ops / 22..1104 B headroom)",
                    "globally linearizable one-time disclosure authority (especially assertion shared lock_rec)",
                    "off-chain proof verification prior to branch preimage or PQSB disclosure",
                ),
                one_time_pqsb_constraint=True,
                preserves_utxoref_full_quorum_15=False,
                recovery_behavior=(
                    "Disjoint branch pool provides PQ recovery (assertion CSV vs hash-lock), "
                    f"but remaining headroom is only {MAX_P2WSH_SCRIPT_BYTES - w_bytes} B and "
                    f"{MAX_SCRIPT_OPS_CONSENSUS - w_ops} ops — cannot embed participant/guardian M-of-N multisig."
                ),
                signing_latency_model=(
                    f"Classical ~{c_bound.total_classical_bits_per_query:.1f} b / idealized Grover "
                    f"~{q_est.idealized_grover_query_bits:.1f} b; reduced pool carries 52.5x..2292.7x signer work penalty."
                ),
                verdict="PASS_DUAL_BRANCH_OR_ONLY_CANNOT_EMBED_MULTISIG",
                rejection_reasons=(
                    f"headroom {MAX_P2WSH_SCRIPT_BYTES - w_bytes} B / {MAX_SCRIPT_OPS_CONSENSUS - w_ops} ops cannot fit +106 B / +5 ops 2-of-3 multisig",
                ),
            )
        )

    # Explicit negative test: reserve_reduced_422_n74 + 2-of-3 multisig (3,679 B > 3,600 B)
    r422_b, r422_o = wrapped_budget(74, tag_budget(8, 74, "AllBlCllllf", "422"), "reserve")
    rows.append(
        MultisigCandidateEval(
            candidate_id="espressovm_reserve_422_n74_plus_2of3_multisig",
            category="reduced_dual_pool_espressovm_wrapper",
            description="Reduced dual-pool reserve_422_n74 (3,573 B / 195 ops) + 2-of-3 OP_CHECKMULTISIG (+106 B / +5 ops)",
            script_type="p2wsh",
            script_bytes=r422_b + 106,  # 3,679 B > 3,600 B!
            counted_ops=r422_o + 5,  # 200 <= 201
            witness_stack_items=51,
            max_witness_item_bytes=73,
            estimated_spend_vsize=estimate_spend_vsize(r422_b + 106, 8, 3, (56,) + (59,) * 7, (0, 73, 73, 32, 32, 1)),
            fits_standard_p2wsh_3600b=False,
            fits_consensus_201_ops=True,
            fits_standard_100_witness_items=True,
            fits_standard_relay=False,
            bitcoin_enforced_approvals=(),
            coordinator_dependent_approvals=(),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=False,
            recovery_behavior="NONSTANDARD under stock Bitcoin Core `-acceptnonstdtxn=0` (3,679 B > 3,600 B P2WSH limit).",
            signing_latency_model="N/A — fails standard relay.",
            verdict="REJECT_STANDARD_P2WSH_SCRIPT_SIZE",
            rejection_reasons=(f"script_bytes={r422_b + 106} exceeds MAX_P2WSH_SCRIPT_BYTES=3600",),
        )
    )

    # ------------------------------------------------------------------
    # Class 4: Separate custody and authorization domains
    # ------------------------------------------------------------------
    l80_vsize = estimate_spend_vsize(l80_bytes, 8, 3, (56,) + (59,) * 7, output_script_bytes=34)
    rows.append(
        MultisigCandidateEval(
            candidate_id="separated_domain_multi_input_pqsb_l80_plus_guardian_utxo",
            category="separate_custody_and_auth_domains",
            description=(
                "Separated domains via 2-input atomic Bitcoin tx: Input 0 = unmodified published PQSB L80 P2WSH "
                "(2,686 B / 201 ops); Input 1 = separate UTXORef 2-of-3..10-of-15 guardian/participant policy UTXO"
            ),
            script_type="p2wsh+p2tr_or_p2wsh",
            script_bytes=l80_bytes,  # per-input max (Input 0: 2,686 B; Input 1: 105..546 B)
            counted_ops=201,  # per-input max (Input 0: 201; Input 1: 4..18)
            witness_stack_items=45,  # per-input max (Input 0: 45; Input 1: 5..18)
            max_witness_item_bytes=73,
            estimated_spend_vsize=l80_vsize + 165,  # ~1,355 vB total across both inputs + residual + payout
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=True,
            fits_standard_100_witness_items=True,
            fits_standard_relay=True,
            bitcoin_enforced_approvals=(
                "Input 0: unmodified published PQSB L80 P2WSH authorization bound to ALL inputs/outputs via BIP-143 SIGHASH_ALL",
                "Input 1: full UTXORef participant/guardian M-of-N (up to 15-of-15 Taproot OP_CHECKSIGADD) bound to Input 0 + ALL outputs",
                "atomic inclusion: spending Input 1 with Input 0 requires BOTH witnesses to validate in Bitcoin consensus",
            ),
            coordinator_dependent_approvals=(
                "CRITICAL COVENANT GAP: without OP_CAT/OP_TXHASH, Bitcoin does NOT stop Input 0's PQSB keyholder from unilaterally constructing a DIFFERENT 1-input tx omitting Input 1; preventing unilateral spend depends on the external Espresso co-authorization provider's policy & disclosure boundary",
                "grind-before-guardian-sign ordering (Input 0 PQSB grinds nLockTime/nSequence privately before Input 1 guardians sign)",
                "write-ahead sticky one-time PQSB reservation ledger + fresh rollover domain per epoch",
            ),
            one_time_pqsb_constraint=True,
            preserves_utxoref_full_quorum_15=True,
            recovery_behavior=(
                "Input 0 rolls unspent residual into a fresh disjoint PQSB commitment pool each epoch; "
                "Input 1 keeps independent CSV recovery; post-disclosure fee bumps MUST use CPFP (never RBF on Input 0)."
            ),
            signing_latency_model="Unmodified published PQSB L80 (2^27.46 trials; no reduced-pool penalty) + <2 ms guardian signing.",
            verdict="RECOMMENDED_OPT_IN_ESPRESSO_PROFILE_WITH_EXPLICIT_COORDINATOR_BOUNDARY",
            rejection_reasons=(),
        )
    )

    rows.append(
        MultisigCandidateEval(
            candidate_id="separated_domain_retained_taproot_custody_external_espresso_coauth",
            category="separate_custody_and_auth_domains",
            description=(
                "Retained UTXORef Taproot V2 custody (unchanged default) paired with external Espresso "
                "transaction-policy & proof/co-authorization tracking interface (no custody mutation)"
            ),
            script_type="p2tr",
            script_bytes=172,
            counted_ops=6,
            witness_stack_items=6,
            max_witness_item_bytes=172,
            estimated_spend_vsize=230,
            fits_standard_p2wsh_3600b=True,
            fits_consensus_201_ops=True,
            fits_standard_100_witness_items=True,
            fits_standard_relay=True,
            bitcoin_enforced_approvals=(
                "full existing UTXORef V2 NUMS Taproot operator + M-of-N guardian quorum + BitVM disprove leaves + CSV recovery",
            ),
            coordinator_dependent_approvals=(
                "external Espresso co-authorization status, proof verification, and policy gating",
            ),
            one_time_pqsb_constraint=False,
            preserves_utxoref_full_quorum_15=True,
            recovery_behavior="Existing UTXORef V2 Taproot CSV + CPFP guardian fee reserve preserved 100% unchanged.",
            signing_latency_model="<2 ms CPU; classical secp256k1 custody preserved as baseline.",
            verdict="RETAIN_AS_DEFAULT_CUSTODY_BASELINE",
            rejection_reasons=(),
        )
    )

    return {
        "schema": "tl-espresso-multisig-compatibility-study/v1",
        "question": (
            "Can the existing UTXORef participant and guardian authorization policy be represented by "
            "an Espresso PQSB SegWit construction within stock Bitcoin's standard transaction limits?"
        ),
        "short_answer": "NO_INLINE_MULTISIG_RETENTION_REQUIRED_OPT_IN_SEPARATED_DOMAIN_VIABLE",
        "custody_decision": {
            "retain_existing_utxoref_taproot_custody_as_default": True,
            "introduce_opt_in_versioned_espresso_profile_alongside_taproot": True,
            "selected_opt_in_profile_id": "utxoref_espresso_pqsb_v1",
            "selected_architecture": "separate_custody_and_authorization_domains",
            "rationale": (
                "Published PQSB SegWit v0 locks use 201/201 counted opcodes (0 spare ops), making inline "
                "addition of even 1 guardian OP_CHECKSIGVERIFY consensus-invalid. True 2-of-2 all-PQSB "
                "inline exceeds both 3,600 B and 201 ops. Existing EspressoVM reduced dual-pool wrappers "
                "have only 0-6 ops and 22-1,104 B headroom (2-branch OR, not M-of-N AND; adding 2-of-3 "
                "multisig pushes reserve_422_n74 to 3,679 B > 3,600 B nonstandard). Single reduced n=74 "
                "PQSB + small classical 2-of-3 fits statically (1,974 B / 187 ops) but incurs a 68.2x "
                "signing-work penalty, lacks PQ recovery, fails for 15-guardian quorums (206 > 201 ops), "
                "and couples participant signing to PQSB nonce grinding. Therefore, existing UTXORef V2 "
                "Taproot custody is retained unchanged, while opt-in Espresso custody uses separated "
                "custody and authorization domains (unmodified PQSB P2WSH vault input + external policy / "
                "optional guardian control input) with explicit coordinator boundary documentation."
            ),
        },
        "one_time_pqsb_operational_implications": {
            "transaction_updates_before_disclosure": (
                "Permitted ONLY while domain state is UNRESERVED. Updating outputs/fees requires re-grinding "
                "(nLockTime, nSequence) privately BEFORE recording a sticky reservation or collecting "
                "classical co-signatures."
            ),
            "transaction_updates_after_disclosure_rbf": (
                "FORBIDDEN. Signing or disclosing a replacement transaction (including BIP-125 RBF) on the "
                "same commitment pool leaks additional openings and collapses the one-time forgery bound."
            ),
            "idempotent_retries": (
                "Re-broadcasting or re-confirming the EXACT byte-identical reserved transaction (matching "
                "sticky tx_fingerprint) is permitted and safe across restarts and chain reorganizations."
            ),
            "fee_bumping": (
                "MUST use Child-Pays-For-Parent (CPFP) spending the residual rollover output, a recipient "
                "output, or an independent guardian fee-reserve UTXO — never RBF on the PQSB vault input."
            ),
            "recovery_and_rollover": (
                "Residual vault change MUST pay to a fresh, disjoint PQSB commitment pool (zero HASH160 "
                "overlap verified by validate_distinct_domains). Emergency recovery requires either a "
                "disjoint PQSB recovery branch (dual-pool assertion CSV wrapper) or a separate recovery domain."
            ),
        },
        "stock_bitcoin_limits": {
            "max_p2wsh_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
            "max_script_ops_consensus": MAX_SCRIPT_OPS_CONSENSUS,
            "max_p2wsh_witness_items": MAX_P2WSH_WITNESS_ITEMS,
            "max_p2wsh_witness_item_bytes": MAX_P2WSH_WITNESS_ITEM_BYTES,
            "max_standard_tx_weight": MAX_STANDARD_TX_WEIGHT,
        },
        "candidates": [asdict(r) for r in rows],
        "qualification_flags": {
            "production_qualified": False,
            "post_quantum_certified": False,
            "covenant_enforced_cross_input_binding": False,
            "security_qualification": "UNVERIFIED",
        },
    }


def _sign_ecdsa_input(ecc, tx, input_index: int, script: bytes, amount: int, secret_int: int) -> bytes:
    digest = tx.bip143_digest(input_index, script, amount)
    return ecc.der(*ecc.sign(secret_int, digest))


def _build_p2wsh_2of3_csv_script(sc, pubs: list[bytes], recovery_pub: bytes, csv_blocks: int) -> bytes:
    return (
        bytes([OP_IF, 0x52])
        + b"".join(sc.push(p) for p in pubs)
        + bytes([0x53, OP_CHECKMULTISIG, OP_ELSE])
        + sc.num(csv_blocks)
        + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
        + sc.push(recovery_pub)
        + bytes([OP_CHECKSIG, OP_ENDIF])
    )


def _build_p2wsh_2of3_plain_script(sc, pubs: list[bytes]) -> bytes:
    return bytes([0x52]) + b"".join(sc.push(p) for p in pubs) + bytes([0x53, OP_CHECKMULTISIG])


def run_multisig_study_regtest(
    pqsb_upstream: Path,
    *,
    expected_binary_sha256: str | None = None,
) -> dict:
    """Execute empirical Core 31.1 regtest (`-acceptnonstdtxn=0`) controls for the multisig study.

    Zero private keys, commitment openings, or raw signed tx hex are exported.
    """
    verify_pinned_pqsb(pqsb_upstream)
    from qsb2 import ecc, p2wsh_tags, script as sc
    from qsb2.tx import Input, Tx, p2wsh_address, parse_tx

    static_study = evaluate_multisig_compatibility_matrix()

    # Deterministic synthetic keys (regtest test-only, never exported)
    g_secs = [0x1111 + i for i in range(3)]
    g_pubs = [ecc.compress(ecc.mul(k)) for k in g_secs]
    rec_sec = 0x2222
    rec_pub = ecc.compress(ecc.mul(rec_sec))

    node = IsolatedRegtestNode(expected_binary_sha256=expected_binary_sha256)
    controls: list[dict] = []
    try:
        # ------------------------------------------------------------------
        # Control 1: Baseline P2WSH 2-of-3 + CSV recovery (normal + CSV early reject + mature accept)
        # ------------------------------------------------------------------
        csv_blocks = 4
        s_base = _build_p2wsh_2of3_csv_script(sc, g_pubs, rec_pub, csv_blocks)
        txid1, vout1, _, _ = node.fund_p2wsh(s_base, 100_000, p2wsh_address, parse_tx)
        _, dest1 = node.new_spk("msig-base-1")
        t0 = time.monotonic()
        tx1 = Tx()
        tx1.inputs = [Input(txid1, vout1, sequence=0xFFFFFFFD)]
        tx1.outputs = [(98_000, dest1)]
        sig0 = _sign_ecdsa_input(ecc, tx1, 0, s_base, 100_000, g_secs[0])
        sig1 = _sign_ecdsa_input(ecc, tx1, 0, s_base, 100_000, g_secs[1])
        tx1.inputs[0].witness = [b"", sig0, sig1, b"\x01", s_base]
        lat1 = round(time.monotonic() - t0, 6)
        raw1 = tx1.serialize()
        rel1 = node.relay(raw1.hex())
        ok1, blk1, err1 = node.mine_tx(raw1.hex())
        if not (rel1["allowed"] and ok1):
            raise RuntimeError(f"Control 1 failed: relay={rel1}, block={err1}")
        controls.append(
            {
                "control_id": "regtest_baseline_p2wsh_2of3_spend",
                "expected_relay": True,
                "observed_relay": rel1["allowed"],
                "expected_block": True,
                "observed_block": ok1,
                "script_bytes": len(s_base),
                "counted_ops": count_bitcoin_script_ops(s_base),
                "witness_items_excluding_script": len(tx1.inputs[0].witness) - 1,
                "tx_vsize": rel1["vsize"],
                "signing_latency_s": lat1,
                "tx_sha256": hashlib.sha256(raw1).hexdigest(),
                "block_hash": blk1,
            }
        )

        # Control 1b: CSV recovery early rejection -> mature acceptance
        txid1r, vout1r, _, _ = node.fund_p2wsh(s_base, 100_000, p2wsh_address, parse_tx)
        _, dest1r = node.new_spk("msig-base-rec")
        tx1r = Tx()
        tx1r.inputs = [Input(txid1r, vout1r, sequence=csv_blocks)]
        tx1r.outputs = [(98_000, dest1r)]
        sigr = _sign_ecdsa_input(ecc, tx1r, 0, s_base, 100_000, rec_sec)
        tx1r.inputs[0].witness = [sigr, b"", s_base]
        raw1r = tx1r.serialize()
        rel1r_early = node.relay(raw1r.hex())
        node.call("generatetoaddress", csv_blocks, node.miner_addr)
        rel1r_mature = node.relay(raw1r.hex())
        ok1r, blk1r, err1r = node.mine_tx(raw1r.hex())
        if rel1r_early["allowed"] or not (rel1r_mature["allowed"] and ok1r):
            raise RuntimeError(f"Control 1b CSV failed: early={rel1r_early}, mature={rel1r_mature}, blk={err1r}")
        controls.append(
            {
                "control_id": "regtest_baseline_p2wsh_csv_recovery",
                "early_relay_rejected": not rel1r_early["allowed"],
                "early_reject_reason": rel1r_early.get("reject-reason"),
                "mature_relay_allowed": rel1r_mature["allowed"],
                "mature_block_mined": ok1r,
                "csv_blocks": csv_blocks,
                "tx_vsize": rel1r_mature["vsize"],
                "block_hash": blk1r,
            }
        )

        # ------------------------------------------------------------------
        # Control 2 (Negative consensus): Published PQSB L64 (n=113, 201 ops) + 1 guardian OP_CHECKSIG (202 ops!)
        # Solve the REAL L64 PQSB witness so Bitcoin Core executes all 201 PQSB ops and hits
        # the exact consensus `Opcode count limit exceeded` error on op #202!
        # ------------------------------------------------------------------
        lock_pub = p2wsh_tags.TagLock.level(64)
        # Replace trailing OP_CHECKSIG (op 201) with OP_CHECKSIGVERIFY (op 201) + <guardian_pub> + OP_CHECKSIG (op 202)
        s_over_ops = lock_pub.script[:-1] + bytes([OP_CHECKSIGVERIFY]) + sc.push(g_pubs[0]) + bytes([OP_CHECKSIG])
        txid2, vout2, _, _ = node.fund_p2wsh(s_over_ops, 100_000, p2wsh_address, parse_tx)
        _, dest2 = node.new_spk("msig-over-ops")
        tx2 = Tx()
        tx2.inputs = [Input(txid2, vout2, sequence=0x80000000)]
        tx2.outputs = [(95_000, dest2)]
        wrapped_over = _bind_lock_to_wrapper(lock_pub, s_over_ops, sc.separators_after)
        sol2, trials2, grind2_s = _solve_lock_python(wrapped_over, tx2, 100_000, max_trials=200_000)
        if sol2 is None:
            raise RuntimeError("Control 2 failed to solve L64 witness before 202-op trigger")
        gsig2 = _sign_ecdsa_input(ecc, tx2, 0, s_over_ops[wrapped_over.codes[-1] :], 100_000, g_secs[0])
        pqsb_wit2 = wrapped_over.witness(tx2, 100_000, sol2)[:-1]
        tx2.inputs[0].witness = [gsig2, *pqsb_wit2, s_over_ops]
        raw2 = tx2.serialize()
        rel2 = node.relay(raw2.hex())
        ok2, _, err2 = node.mine_tx(raw2.hex())
        if rel2["allowed"] or ok2 or "Operation limit exceeded" not in (rel2.get("reject-reason") or ""):
            raise RuntimeError(f"Control 2 did not hit Operation limit exceeded: relay={rel2}, blk={err2}")
        controls.append(
            {
                "control_id": "regtest_negative_published_pqsb_plus_1_guardian_exceeds_201_ops",
                "expected_relay": False,
                "observed_relay": rel2["allowed"],
                "expected_block": False,
                "observed_block": ok2,
                "script_bytes": len(s_over_ops),
                "counted_ops": count_bitcoin_script_ops(s_over_ops),
                "pqsb_l64_real_grind_trials": trials2,
                "pqsb_l64_real_grind_latency_s": grind2_s,
                "relay_reject_reason": rel2.get("reject-reason"),
                "block_reject_reason": err2,
            }
        )

        # ------------------------------------------------------------------
        # Control 3 (Negative standardness): Reduced dual-pool reserve_422_n74 (3,573 B) + 2-of-3 multisig (3,679 B > 3,600 B)
        # ------------------------------------------------------------------
        def _make_n74_lock(schedule: str, joins: str) -> p2wsh_tags.TagLock:
            return p2wsh_tags.TagLock.generate(
                (59,) * 8,
                74,
                schedule,
                joins,
                1 if joins == "422" else 2,
            )

        lk_a = _make_n74_lock("AllBlCllllf", "422")
        lk_b = _make_n74_lock("AllBlCllllf", "422")
        sk_a, pk_a = _make_lamport_branch_pair("msig-c3-a")
        _, pk_b = _make_lamport_branch_pair("msig-c3-b")
        s_res422 = _build_dual_pool_reserve_script(sc, lk_a, lk_b, pk_a, pk_b)
        s_res422_msig = s_res422 + bytes([OP_VERIFY]) + _build_p2wsh_2of3_plain_script(sc, g_pubs)
        txid3, vout3, _, _ = node.fund_p2wsh(s_res422_msig, 100_000, p2wsh_address, parse_tx)
        _, dest3 = node.new_spk("msig-over-3600")
        tx3 = Tx()
        tx3.inputs = [Input(txid3, vout3, sequence=0x80000000)]
        tx3.outputs = [(95_000, dest3)]
        tx3.inputs[0].witness = [b"\x00"] * 50 + [s_res422_msig]
        raw3 = tx3.serialize()
        rel3 = node.relay(raw3.hex())
        if rel3["allowed"]:
            raise RuntimeError(f"Control 3 unexpectedly passed standard relay (>3600 B): {rel3}")
        controls.append(
            {
                "control_id": "regtest_negative_dual_pool_reserve_plus_2of3_exceeds_3600b",
                "expected_relay": False,
                "observed_relay": rel3["allowed"],
                "script_bytes": len(s_res422_msig),
                "counted_ops": count_bitcoin_script_ops(s_res422_msig),
                "relay_reject_reason": rel3.get("reject-reason"),
            }
        )

        # ------------------------------------------------------------------
        # Control 4 (Positive hybrid inline + BIP-143 coupling proof):
        # Single reduced PQSB n=74 (T=59 test profile) + classical 2-of-3 OP_CHECKMULTISIG
        # ------------------------------------------------------------------
        lk_hyb = _make_n74_lock("AllBlCllllf", "422")
        s_hyb = lk_hyb.script + bytes([OP_VERIFY]) + _build_p2wsh_2of3_plain_script(sc, g_pubs)
        txid4, vout4, _, _ = node.fund_p2wsh(s_hyb, 100_000, p2wsh_address, parse_tx)
        _, dest4 = node.new_spk("msig-hybrid-n74")
        tx4 = Tx()
        tx4.inputs = [Input(txid4, vout4, sequence=0x80000000)]
        tx4.outputs = [(95_000, dest4)]
        wrapped_hyb = _bind_lock_to_wrapper(lk_hyb, s_hyb, sc.separators_after)
        sol4, trials4, grind4_s = _solve_lock_python(wrapped_hyb, tx4, 100_000, max_trials=50_000)
        if sol4 is None:
            raise RuntimeError("Control 4 failed to solve reduced n=74 T=59 test profile")
        t_ecdsa = time.monotonic()
        last_sep = wrapped_hyb.codes[-1]
        tail_script = s_hyb[last_sep:]
        gsig0 = _sign_ecdsa_input(ecc, tx4, 0, tail_script, 100_000, g_secs[0])
        gsig1 = _sign_ecdsa_input(ecc, tx4, 0, tail_script, 100_000, g_secs[1])
        ecdsa4_s = round(time.monotonic() - t_ecdsa, 6)
        pqsb_wit4 = wrapped_hyb.witness(tx4, 100_000, sol4)[:-1]
        tx4.inputs[0].witness = [b"", gsig0, gsig1, *pqsb_wit4, s_hyb]
        raw4 = tx4.serialize()
        rel4 = node.relay(raw4.hex())
        ok4, blk4, err4 = node.mine_tx(raw4.hex())
        if not (rel4["allowed"] and ok4):
            raise RuntimeError(f"Control 4 hybrid inline failed: relay={rel4}, blk={err4}")

        # Prove BIP-143 coupling: bumping nLockTime by +1 invalidates classical guardian signatures
        tx4_mut = Tx()
        tx4_mut.inputs = [Input(txid4, vout4, sequence=0x80000000)]
        tx4_mut.outputs = [(95_000, dest4)]
        tx4_mut.locktime = tx4.locktime + 1
        tx4_mut.inputs[0].witness = list(tx4.inputs[0].witness)
        rel4_mut = node.relay(tx4_mut.serialize().hex())

        controls.append(
            {
                "control_id": "regtest_hybrid_inline_reduced_n74_plus_2of3_classical",
                "note": "Uses T=59 test profile for CPU solve; real L80 n=74 requires ~2^33.55 trials (68.2x penalty)",
                "expected_relay": True,
                "observed_relay": rel4["allowed"],
                "expected_block": True,
                "observed_block": ok4,
                "script_bytes": len(s_hyb),
                "counted_ops": count_bitcoin_script_ops(s_hyb),
                "witness_items_excluding_script": len(tx4.inputs[0].witness) - 1,
                "tx_vsize": rel4["vsize"],
                "pqsb_grind_trials_t59_control": trials4,
                "pqsb_grind_latency_s": grind4_s,
                "classical_2of3_sign_latency_s": ecdsa4_s,
                "bip143_locktime_mutation_rejected": not rel4_mut["allowed"],
                "block_hash": blk4,
            }
        )

        # ------------------------------------------------------------------
        # Control 5 (Positive EspressoVM dual-pool wrapper): unmodified reserve_reduced_224_n74 (3,573 B / 195 ops)
        # ------------------------------------------------------------------
        lk5_a = _make_n74_lock("AlBllCllllf", "224")
        lk5_b = _make_n74_lock("AlBllCllllf", "224")
        sk5_a, pk5_a = _make_lamport_branch_pair("msig-c5-a")
        _, pk5_b = _make_lamport_branch_pair("msig-c5-b")
        s_res224 = _build_dual_pool_reserve_script(sc, lk5_a, lk5_b, pk5_a, pk5_b)
        txid5, vout5, _, _ = node.fund_p2wsh(s_res224, 100_000, p2wsh_address, parse_tx)
        _, dest5 = node.new_spk("msig-dual-pool")
        tx5 = Tx()
        tx5.inputs = [Input(txid5, vout5, sequence=0x80000000)]
        tx5.outputs = [(95_000, dest5)]
        wrapped5 = _bind_lock_to_wrapper(lk5_a, s_res224, sc.separators_after)
        sol5, trials5, grind5_s = _solve_lock_python(wrapped5, tx5, 100_000, max_trials=50_000)
        if sol5 is None:
            raise RuntimeError("Control 5 failed to solve dual-pool reserve_224_n74")
        pqsb_wit5 = wrapped5.witness(tx5, 100_000, sol5)[:-1]
        tx5.inputs[0].witness = [*pqsb_wit5, sk5_a["y0"], sk5_a["x0"], b"\x01", s_res224]
        raw5 = tx5.serialize()
        rel5 = node.relay(raw5.hex())
        ok5, blk5, err5 = node.mine_tx(raw5.hex())
        if not (rel5["allowed"] and ok5):
            raise RuntimeError(f"Control 5 dual-pool reserve failed: relay={rel5}, blk={err5}")
        controls.append(
            {
                "control_id": "regtest_espressovm_unmodified_dual_pool_reserve_224_n74",
                "expected_relay": True,
                "observed_relay": rel5["allowed"],
                "expected_block": True,
                "observed_block": ok5,
                "script_bytes": len(s_res224),
                "counted_ops": count_bitcoin_script_ops(s_res224),
                "witness_items_excluding_script": len(tx5.inputs[0].witness) - 1,
                "tx_vsize": rel5["vsize"],
                "pqsb_grind_trials_t59_control": trials5,
                "pqsb_grind_latency_s": grind5_s,
                "block_hash": blk5,
            }
        )

        # ------------------------------------------------------------------
        # Control 6 (Positive separated domains — RECOMMENDED opt-in pattern):
        # Input 0 = unmodified published PQSB L64 (n=113, 2,686 B, 201 ops — REAL L64 grind!)
        # Input 1 = separate 2-of-3 guardian control UTXO (105 B, 4 ops)
        # ------------------------------------------------------------------
        lk6 = p2wsh_tags.TagLock.level(64)
        s_guard = _build_p2wsh_2of3_plain_script(sc, g_pubs)
        txid6_v, vout6_v, _, _ = node.fund_p2wsh(lk6.script, 200_000, p2wsh_address, parse_tx)
        txid6_g, vout6_g, _, _ = node.fund_p2wsh(s_guard, 10_000, p2wsh_address, parse_tx)
        _, dest6_payout = node.new_spk("msig-sep-payout")
        _, dest6_residual = node.new_spk("msig-sep-residual")
        tx6 = Tx()
        tx6.inputs = [
            Input(txid6_v, vout6_v, sequence=0x80000000),
            Input(txid6_g, vout6_g, sequence=0xFFFFFFFD),
        ]
        tx6.outputs = [(50_000, dest6_payout), (156_000, dest6_residual)]
        # Input 0 grinds REAL L64 PQSB with Input 1 already bound into BIP-143 hashPrevouts & hashSequence!
        sol6, trials6, grind6_s = _solve_lock_python(lk6, tx6, 200_000, max_trials=200_000)
        if sol6 is None:
            raise RuntimeError("Control 6 failed to solve published L64 PQSB")
        t_g6 = time.monotonic()
        gs6_0 = _sign_ecdsa_input(ecc, tx6, 1, s_guard, 10_000, g_secs[0])
        gs6_1 = _sign_ecdsa_input(ecc, tx6, 1, s_guard, 10_000, g_secs[1])
        lat_g6 = round(time.monotonic() - t_g6, 6)
        tx6.inputs[0].witness = lk6.witness(tx6, 200_000, sol6)
        tx6.inputs[1].witness = [b"", gs6_0, gs6_1, s_guard]
        raw6 = tx6.serialize()
        rel6 = node.relay(raw6.hex())
        ok6, blk6, err6 = node.mine_tx(raw6.hex())
        if not (rel6["allowed"] and ok6):
            raise RuntimeError(f"Control 6 separated dual-domain failed: relay={rel6}, blk={err6}")
        controls.append(
            {
                "control_id": "regtest_separated_domains_atomic_pqsb_l64_plus_2of3_guardian_input",
                "expected_relay": True,
                "observed_relay": rel6["allowed"],
                "expected_block": True,
                "observed_block": ok6,
                "input0_pqsb_script_bytes": len(lk6.script),
                "input0_pqsb_counted_ops": count_bitcoin_script_ops(lk6.script),
                "input0_pqsb_witness_items": len(tx6.inputs[0].witness) - 1,
                "input1_guardian_script_bytes": len(s_guard),
                "input1_guardian_counted_ops": count_bitcoin_script_ops(s_guard),
                "input1_guardian_witness_items": len(tx6.inputs[1].witness) - 1,
                "combined_tx_vsize": rel6["vsize"],
                "pqsb_l64_real_grind_trials": trials6,
                "pqsb_l64_real_grind_latency_s": grind6_s,
                "guardian_2of3_sign_latency_s": lat_g6,
                "block_hash": blk6,
            }
        )

        # ------------------------------------------------------------------
        # Control 7 (Honesty control — Covenant gap):
        # Prove Bitcoin allows spending a standalone PQSB input WITHOUT the guardian input
        # if the PQSB keyholder ignores coordinator policy (no OP_CAT/OP_TXHASH covenant).
        # ------------------------------------------------------------------
        lk7 = p2wsh_tags.TagLock.level(64)
        txid7, vout7, _, _ = node.fund_p2wsh(lk7.script, 100_000, p2wsh_address, parse_tx)
        _, dest7_divert = node.new_spk("msig-covenant-gap-proof")
        tx7 = Tx()
        tx7.inputs = [Input(txid7, vout7, sequence=0x80000000)]
        tx7.outputs = [(96_000, dest7_divert)]
        sol7, trials7, grind7_s = _solve_lock_python(lk7, tx7, 100_000, max_trials=200_000)
        if sol7 is None:
            raise RuntimeError("Control 7 failed to solve published L64 PQSB")
        tx7.inputs[0].witness = lk7.witness(tx7, 100_000, sol7)
        rel7 = node.relay(tx7.serialize().hex())
        ok7, blk7, err7 = node.mine_tx(tx7.serialize().hex())
        if not (rel7["allowed"] and ok7):
            raise RuntimeError(f"Control 7 covenant-gap control unexpected reject: {rel7} {err7}")
        controls.append(
            {
                "control_id": "regtest_covenant_gap_unilateral_pqsb_spend_without_guardian_input",
                "proves_covenant_gap": True,
                "observed_relay": rel7["allowed"],
                "observed_block": ok7,
                "tx_vsize": rel7["vsize"],
                "pqsb_l64_real_grind_trials": trials7,
                "pqsb_l64_real_grind_latency_s": grind7_s,
                "interpretation": (
                    "Stock Bitcoin accepts a 1-input PQSB spend that omits the guardian control input. "
                    "Therefore, preventing unilateral vault release depends on the external Espresso "
                    "co-authorization provider's policy boundary (or retaining Taproot custody)."
                ),
                "block_hash": blk7,
            }
        )

        node.check_isolation_still_holds()
        return {
            **static_study,
            "regtest_execution": {
                "executed": True,
                "core_version": 310100,
                "core_binary_sha256": node.binary_sha256,
                "chain": "regtest",
                "network_active": False,
                "connections": 0,
                "standard_policy_enforced": True,
                "standardness_probe_reason": node.policy_probe["reject_reason"],
                "pqsb_pinned_commit": "3580b122962cca4089b92ae11cbd0ab1791682c5",
                "controls_count": len(controls),
                "controls": controls,
            },
        }
    finally:
        node.stop()
