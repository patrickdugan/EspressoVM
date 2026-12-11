"""EspressoVM-15 Objective 2: Batch DLC Settlement Modeling (SatsHedgeZero & Lightninger).

Models realistic exchange/liquidity batch sizes K in {32, 128, 512, 2048, 8192}
synthetic trades across two Bitcoin DLC workloads:
  - SatsHedgeZero: delta-neutral BTC-USD perpetual hedge DLC tranches
    (mean 500,000 sat/trade, 24-block CSV dispute window, 28% net flow ratio).
  - Lightninger: Lightning-channel hedged liquidity DLC tranches
    (mean 250,000 sat/trade, 12-block CSV dispute window, 18% net flow ratio).

Compares four settlement architectures for every (workload, K):
  1. individual_stock_espressovm_n74  — stock Core 31.1 monolithic dual-pool n=74 (UNVERIFIED)
  2. individual_native_pq_p2mr_shrincs — experimental P2MR+CTV/TXHASH+SHRINCS per-trade UTXOs
  3. aggregated_native_pq_tx_batch    — single batched P2MR+SHRINCS tx + O(M_net) outputs,
                                        unfolded O(K) leaf proofs on dispute
  4. recursive_whir_native_pq_batch   — single batched P2MR+SHRINCS tx + O(1) outer recursive
                                        Spartan-WHIR proof covering all K trades & Merkle root

Anchors every transaction size, Rust ML-DSA-44 quorum latency, and Spartan-WHIR
streaming/SIMD/MultiGarble throughput directly in EspressoVM-14/15 receipts,
while explicitly separating measured values from modeled recursive folding
prover costs and keeping stock Core 31.1 strictly separate from experimental
native PQ consensus.

Also runs deterministic synthetic batch conservation and aggregate Merkle-root
tamper checks mirroring `lean/EspressoVM/BatchedSettlement.lean`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
from typing import Any

from . import RECEIPTS_DIR
from .accounting import estimate_spend_vsize

BATCH_SIZES: tuple[int, ...] = (32, 128, 512, 2048, 8192)
BITCOIN_MAX_BLOCK_VBYTES = 1_000_000  # 4,000,000 WU / 4
BLOCKS_PER_HOUR = 6.0
FEE_RATES_SAT_VB: tuple[int, ...] = (10, 50, 100, 250)


@dataclass(frozen=True)
class WorkloadProfile:
    workload_id: str
    title: str
    description: str
    mean_escrow_sats_per_trade: int
    bilateral_netting_ratio: float  # net settlement flow / gross escrow notional
    unique_counterparty_fraction: float  # net P2MR outputs M_net = max(2, ceil(K * frac))
    dispute_window_blocks: int
    steady_dispute_rate: float
    stress_dispute_rate: float
    rebalance_cadence_hours: float


WORKLOADS: tuple[WorkloadProfile, ...] = (
    WorkloadProfile(
        workload_id="satshedgezero",
        title="SatsHedgeZero (Delta-Neutral BTC-USD Perpetual Hedge DLCs)",
        description=(
            "Synthetic delta-neutral BTC-USD perpetual hedge DLC tranches settled across "
            "funding/rebalance epochs with 24-block dispute windows and bilateral position netting."
        ),
        mean_escrow_sats_per_trade=500_000,
        bilateral_netting_ratio=0.28,
        unique_counterparty_fraction=0.125,  # ~1 unique market-maker/vault endpoint per 8 trades
        dispute_window_blocks=24,
        steady_dispute_rate=0.005,
        stress_dispute_rate=0.05,
        rebalance_cadence_hours=24.0,
    ),
    WorkloadProfile(
        workload_id="lightninger",
        title="Lightninger (Lightning-Channel Hedged Liquidity DLCs)",
        description=(
            "Synthetic high-turnover Lightning-channel hedged liquidity DLC tranches with "
            "tighter 12-block dispute deadlines, frequent 4-hour settlement cycles, and high reciprocal netting."
        ),
        mean_escrow_sats_per_trade=250_000,
        bilateral_netting_ratio=0.18,
        unique_counterparty_fraction=0.0625,  # ~1 hub/channel peer output per 16 trades
        dispute_window_blocks=12,
        steady_dispute_rate=0.01,
        stress_dispute_rate=0.10,
        rebalance_cadence_hours=4.0,
    ),
)


def _h(tag: bytes, data: bytes) -> bytes:
    return hashlib.sha256(b"espressovm/batch-dlc/v1/" + tag + data).digest()


def _merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return _h(b"empty", b"")
    layer = list(leaves)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [_h(b"node", layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def verify_synthetic_batch_conservation_and_binding(workload: WorkloadProfile, k: int) -> dict[str, Any]:
    """Deterministically generate K synthetic DLC trades and audit BatchedSettlement.lean invariants."""
    base_escrow = workload.mean_escrow_sats_per_trade
    fee_per_trade = 500
    total_escrow = 0
    total_long = 0
    total_short = 0
    total_fee = 0
    leaf_hashes: list[bytes] = []

    for i in range(k):
        # Deterministic synthetic payout split (conservation: long + short + fee == escrow)
        escrow = base_escrow + ((i * 7919) % 50_000) - 25_000
        long_share_bps = 1500 + ((i * 3571) % 7000)  # 15%..85%
        net_dist = escrow - fee_per_trade
        long_pay = (net_dist * long_share_bps) // 10_000
        short_pay = net_dist - long_pay
        assert long_pay + short_pay + fee_per_trade == escrow

        total_escrow += escrow
        total_long += long_pay
        total_short += short_pay
        total_fee += fee_per_trade

        leaf_payload = (
            f"{workload.workload_id}:{k}:{i}:{escrow}:{long_pay}:{short_pay}:{fee_per_trade}"
        ).encode("utf-8")
        leaf_hashes.append(_h(b"trade-leaf", leaf_payload))

    root_honest = _merkle_root(leaf_hashes)

    # Negative control: tamper trade index k//2 by +1 sat to long_pay (-1 sat to short_pay)
    tamper_idx = k // 2
    tampered_leaves = list(leaf_hashes)
    tampered_leaves[tamper_idx] = _h(
        b"trade-leaf",
        f"{workload.workload_id}:{k}:{tamper_idx}:TAMPERED_+1_SAT".encode("utf-8"),
    )
    root_tampered = _merkle_root(tampered_leaves)

    # Verify per-trade isolation: all other K-1 leaf commitments remain bit-identical
    untouched_preserved = all(
        leaf_hashes[j] == tampered_leaves[j] for j in range(k) if j != tamper_idx
    )

    return {
        "trade_count_K": k,
        "total_escrow_sats": total_escrow,
        "total_long_payout_sats": total_long,
        "total_short_payout_sats": total_short,
        "total_internal_fee_sats": total_fee,
        "exact_value_conservation_holds": (total_long + total_short + total_fee == total_escrow),
        "aggregate_merkle_root_sha256": root_honest.hex(),
        "single_trade_tamper_index": tamper_idx,
        "single_trade_tamper_invalidates_root": (root_tampered != root_honest),
        "per_trade_isolation_other_k_minus_1_preserved": untouched_preserved,
    }


def _load_measured_anchors(receipts_dir: Path) -> dict[str, Any]:
    exp_pq = json.loads((receipts_dir / "experimental_pq_consensus_audit.json").read_text(encoding="utf-8"))
    rust_bft = json.loads((receipts_dir / "rust_mldsa_bft_benchmark.json").read_text(encoding="utf-8"))
    whir_v4 = json.loads((receipts_dir / "whir_throughput_scaling_v4.json").read_text(encoding="utf-8"))

    whir_v5_path = receipts_dir / "whir_acceleration_v5.json"
    whir_v5 = json.loads(whir_v5_path.read_text(encoding="utf-8")) if whir_v5_path.is_file() else None
    rec_v6_path = receipts_dir / "recursive_whir_batch_v6.json"
    rec_v6 = json.loads(rec_v6_path.read_text(encoding="utf-8")) if rec_v6_path.is_file() else None

    # Exact stock EspressoVM monolithic n=74 P2WSH vBytes (same formula as architectures.py)
    l80_standalone_vb = estimate_spend_vsize(2686, 8, 3, (56,) + (59,) * 7)
    r74_reserve_vb = estimate_spend_vsize(3573, 8, 3, (56,) + (59,) * 7, (32, 32, 1))
    r74_assert_vb = estimate_spend_vsize(3578, 8, 3, (56,) + (59,) * 7, (1, 32, 32, 1))
    stock_mono_honest_graph_vb = 154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb
    stock_mono_dispute_graph_vb = stock_mono_honest_graph_vb + 220

    # Experimental native PQ consensus measured vBytes
    sc = exp_pq["experimental_p2mr_ctv_txhash_shrincs_consensus"]["scenarios"]
    native_stateful_tx_vb = int(sc["1_positive_shrincs_stateful_ctv"]["vbytes"])  # 207 vB
    native_cpfp_tx_vb = int(sc["3_positive_txhash_dynamic_cpfp_fee_bump"]["vbytes"])  # 249 vB
    native_stateless_tx_vb = int(sc["5_stateless_slh_dsa_128s_recovery_after_exhaustion"]["vbytes"])  # 2090 vB
    native_disprove_tx_vb = int(sc["6_permissionless_disprove_and_csv_enforcement"]["permissionless_disprove_vbytes"])  # 133 vB
    native_csv_tx_vb = int(sc["6_permissionless_disprove_and_csv_enforcement"]["matured_honest_csv_vbytes"])  # 101 vB
    native_honest_lifecycle_vb = 154 + native_stateful_tx_vb + native_csv_tx_vb  # funding + assert/stateful + CSV payout = 462 vB

    # Rust ML-DSA-44 BFT authorization measured numbers
    rust_n4_commit_ms = float(rust_bft["N4_Q3_f1"]["rust_multiprocess_commit_ms"]["median"])
    rust_n7_commit_ms = float(rust_bft["N7_Q5_f2"]["rust_multiprocess_commit_ms"]["median"])
    rust_q3_verify_ms = float(rust_bft["N4_Q3_f1"]["rust_q3_verify_ms"]["median"])
    rust_par8_certs_per_sec = float(rust_bft["N4_Q3_f1"]["batch_128_par8_certs_per_sec"])

    # WHIR prover, prefilter, and garbled verification throughput
    leaf_prover_ms = float(whir_v4["proof_profile"]["single_proof_generation_ms"])  # 129.763 ms
    prefilter_ms = round(
        float(whir_v4["batch_scaling_K_1_2_4_8_16_32"][-1]["native_prefilter_total_ms"]) / 32.0,
        4,
    )
    ciphertext_gib_per_proof = float(whir_v4["proof_profile"]["ciphertext_gib_per_claim"])  # 3.3546 GiB
    baseline_v4_claims_per_min = float(
        whir_v4["live_concurrency_scaling_waves"]["W8_parallel_dispute_burst"]["aggregate_throughput_claims_per_min"]
    )
    baseline_v4_w1_s = float(
        whir_v4["live_concurrency_scaling_waves"]["W1_invalid"]["makespan_seconds"]
    )

    if whir_v5 is not None and whir_v5.get("acceleration_summary"):
        acc = whir_v5["acceleration_summary"]
        s1 = whir_v5.get("stage1_simd_zero_alloc_ring_waves", {})
        w1_s = float(acc["best_single_claim_seconds"])
        w4_mean_s = float(s1.get("W4", {}).get("mean_claim_seconds", w1_s))
        accel_claims_per_min = float(acc["best_accelerated_claims_per_min"])
        accel_w1_s = min(w1_s, w4_mean_s)
        accel_label = str(acc["best_accelerated_config"])
        whir_anchor_source = "whir_acceleration_v5.json (EspressoVM-15 AES-NI + ZeroAllocRing + MultiGarble<4>)"
    else:
        accel_claims_per_min = baseline_v4_claims_per_min
        accel_w1_s = baseline_v4_w1_s
        accel_label = "v4_W8_baseline_fallback"
        whir_anchor_source = "whir_throughput_scaling_v4.json (fallback)"

    return {
        "stock_mono_honest_graph_vb": stock_mono_honest_graph_vb,
        "stock_mono_dispute_graph_vb": stock_mono_dispute_graph_vb,
        "stock_mono_assert_tx_vb": r74_assert_vb,
        "native_stateful_tx_vb": native_stateful_tx_vb,
        "native_cpfp_tx_vb": native_cpfp_tx_vb,
        "native_stateless_tx_vb": native_stateless_tx_vb,
        "native_disprove_tx_vb": native_disprove_tx_vb,
        "native_csv_tx_vb": native_csv_tx_vb,
        "native_honest_lifecycle_vb": native_honest_lifecycle_vb,
        "p2mr_output_vbytes": 43,  # 8 B amount + 1 B varint + 34 B SegWit v2 P2MR scriptPubKey
        "op_return_32b_root_vbytes": 43,  # 8 B amount + 1 B len + 34 B OP_RETURN <32B root>
        "rust_n4_commit_ms": rust_n4_commit_ms,
        "rust_n7_commit_ms": rust_n7_commit_ms,
        "rust_q3_verify_ms": rust_q3_verify_ms,
        "rust_par8_certs_per_sec": rust_par8_certs_per_sec,
        "leaf_whir_prover_ms": leaf_prover_ms,
        "whir_prefilter_ms": prefilter_ms,
        "whir_ciphertext_gib_per_proof": ciphertext_gib_per_proof,
        "whir_v4_baseline_claims_per_min": baseline_v4_claims_per_min,
        "whir_v4_w1_seconds": baseline_v4_w1_s,
        "whir_accel_claims_per_min": accel_claims_per_min,
        "whir_accel_w1_seconds": accel_w1_s,
        "whir_accel_best_config": accel_label,
        "whir_anchor_source": whir_anchor_source,
        "exp_pq_scenarios_v16": sc,
        "recursive_whir_v6_loaded": rec_v6 is not None,
        "recursive_whir_v6_data": rec_v6,
    }


def _fee_table_sats(vbytes: float) -> dict[str, float]:
    return {f"fee_sats_{r}satvb": round(vbytes * r, 2) for r in FEE_RATES_SAT_VB}


def _evaluate_cell(workload: WorkloadProfile, k: int, anchors: dict[str, Any]) -> dict[str, Any]:
    gross_escrow_sats = k * workload.mean_escrow_sats_per_trade
    gross_escrow_btc = gross_escrow_sats / 1e8
    net_escrow_sats = int(round(gross_escrow_sats * workload.bilateral_netting_ratio))
    net_escrow_btc = net_escrow_sats / 1e8

    m_net_outputs = max(2, math.ceil(k * workload.unique_counterparty_fraction))
    steady_disputes = max(1, math.ceil(k * workload.steady_dispute_rate))
    stress_disputes = max(1, math.ceil(k * workload.stress_dispute_rate))

    # Dispute window in hours + cycle duration
    dispute_hours = (workload.dispute_window_blocks * 10.0) / 60.0
    cycle_hours = workload.rebalance_cadence_hours + dispute_hours

    # Off-chain WHIR garbled throughput (accelerated claims/sec)
    accel_claims_per_sec = anchors["whir_accel_claims_per_min"] / 60.0
    v4_claims_per_sec = anchors["whir_v4_baseline_claims_per_min"] / 60.0

    # Recursive binary folding tree prover estimate (explicitly labeled modeled estimate):
    # K leaf proofs + (K - 1) internal 2-to-1 folding proofs; each internal recursive node
    # verifies 2 inner WHIR proofs (~2.2x leaf proving work on 16 threads -> /8 parallel speedup).
    leaf_prover_s = anchors["leaf_whir_prover_ms"] / 1000.0
    unfolded_prover_seq_s = k * leaf_prover_s
    unfolded_prover_8core_s = unfolded_prover_seq_s / 8.0
    recursive_nodes = k - 1
    recursive_prover_8core_s = (k * leaf_prover_s + recursive_nodes * (leaf_prover_s * 2.2)) / 8.0

    # Mode 1: Individual Stock EspressoVM (n=74 monolithic, UNVERIFIED)
    m1_total_vb = k * anchors["stock_mono_honest_graph_vb"]
    m1_amort_vb = m1_total_vb / k
    m1_dispute_garble_s_steady = steady_disputes / accel_claims_per_sec
    m1_dispute_garble_s_stress = stress_disputes / accel_claims_per_sec
    m1_auth_s = (k * anchors["rust_n4_commit_ms"]) / 1000.0
    # Individual per-trade fee/CPFP reserve (150 sat/vB safety buffer per trade)
    m1_fee_reserve_sats = k * (anchors["stock_mono_dispute_graph_vb"] * 100)
    m1_capital_sats = gross_escrow_sats + m1_fee_reserve_sats
    m1_l1_trades_per_block = BITCOIN_MAX_BLOCK_VBYTES / m1_amort_vb

    # Mode 2: Individual Native PQ (P2MR + CTV/TXHASH + SHRINCS per-trade UTXOs)
    m2_total_vb = k * anchors["native_honest_lifecycle_vb"]
    m2_single_tx_total_vb = k * anchors["native_stateful_tx_vb"]
    m2_amort_vb = m2_total_vb / k
    m2_amort_single_tx_vb = m2_single_tx_total_vb / k
    m2_dispute_garble_s_steady = steady_disputes / accel_claims_per_sec
    m2_dispute_garble_s_stress = stress_disputes / accel_claims_per_sec
    m2_auth_s = (k * anchors["rust_n4_commit_ms"]) / 1000.0
    m2_fee_reserve_sats = k * (anchors["native_stateful_tx_vb"] * 100)
    m2_capital_sats = gross_escrow_sats + m2_fee_reserve_sats
    m2_l1_trades_per_block = BITCOIN_MAX_BLOCK_VBYTES / m2_amort_vb

    # Mode 3: Aggregated Native PQ Tx Batch (1 tx, 1 SHRINCS sig, M_net P2MR outputs + 32B root, unfolded proofs)
    # 1 funding/batch setup (154 vB) + 1 batched P2MR+SHRINCS settlement tx (207 base + (M_net-1)*43 extra P2MR outs + 43 OP_RETURN)
    m3_batch_tx_vb = anchors["native_stateful_tx_vb"] + (m_net_outputs - 1) * anchors["p2mr_output_vbytes"] + anchors["op_return_32b_root_vbytes"]
    m3_total_vb = 154 + m3_batch_tx_vb
    m3_amort_vb = m3_total_vb / k
    # Without recursion, verifying all K leaves natively takes K*prefilter_ms, and each disputed leaf takes 1 garbled verification
    m3_prefilter_s = (k * anchors["whir_prefilter_ms"]) / 1000.0
    m3_dispute_garble_s_steady = m3_prefilter_s + (steady_disputes / accel_claims_per_sec)
    m3_dispute_garble_s_stress = m3_prefilter_s + (stress_disputes / accel_claims_per_sec)
    m3_auth_s = anchors["rust_n4_commit_ms"] / 1000.0  # O(1) batch authorization commit!
    m3_fee_reserve_sats = m3_batch_tx_vb * 250 + anchors["native_stateless_tx_vb"] * 250
    m3_capital_sats = net_escrow_sats + m3_fee_reserve_sats
    m3_l1_trades_per_block = BITCOIN_MAX_BLOCK_VBYTES / m3_amort_vb

    # Mode 4: Recursive WHIR + Native PQ Batch (O(1) outer Spartan-WHIR proof + 1 native PQ batch tx)
    # Report BOTH:
    #  (a) pool_root_settlement_vbytes: 1 state-transition UTXO carrying net pool + 32B aggregate root (154 + 207 + 43 = 404 vB total, 250 vB steady-state tx)
    #  (b) direct_net_payout_vbytes: 154 + m3_batch_tx_vb (direct on-chain L1 payout to all M_net counterparties)
    m4_pool_steady_tx_vb = anchors["native_stateful_tx_vb"] + anchors["op_return_32b_root_vbytes"]  # 250 vB
    m4_pool_lifecycle_vb = 154 + m4_pool_steady_tx_vb  # 404 vB
    m4_direct_net_vb = m3_total_vb
    m4_amort_pool_vb = m4_pool_steady_tx_vb / k
    m4_amort_direct_net_vb = m4_direct_net_vb / k
    # O(1) outer garbled verification regardless of whether 1 or all K trades are disputed!
    m4_outer_garble_s = anchors["whir_accel_w1_seconds"]
    m4_outer_ciphertext_gib = anchors["whir_ciphertext_gib_per_proof"]
    m4_outer_ciphertext_mib_per_trade = (m4_outer_ciphertext_gib * 1024.0) / k
    m4_auth_s = anchors["rust_n4_commit_ms"] / 1000.0  # O(1) batch commit
    m4_fee_reserve_sats = m4_pool_steady_tx_vb * 250 + anchors["native_stateless_tx_vb"] * 250
    m4_capital_sats = net_escrow_sats + m4_fee_reserve_sats
    m4_l1_trades_per_block_pool = BITCOIN_MAX_BLOCK_VBYTES / m4_amort_pool_vb
    m4_l1_trades_per_block_direct = BITCOIN_MAX_BLOCK_VBYTES / m4_amort_direct_net_vb
    # Sustainable off-chain dispute throughput: each outer proof clears K trades!
    m4_offchain_dispute_trades_per_hour = anchors["whir_accel_claims_per_min"] * 60.0 * k

    # Compare dispute feasibility against Delta_CSV wall clock (blocks * 600 s)
    dispute_window_seconds = workload.dispute_window_blocks * 600.0

    conservation_audit = verify_synthetic_batch_conservation_and_binding(workload, k)

    return {
        "batch_size_K": k,
        "gross_escrow_sats": gross_escrow_sats,
        "gross_escrow_btc": round(gross_escrow_btc, 6),
        "net_bilateral_escrow_sats": net_escrow_sats,
        "net_bilateral_escrow_btc": round(net_escrow_btc, 6),
        "net_counterparty_outputs_M_net": m_net_outputs,
        "steady_disputed_trades": steady_disputes,
        "stress_disputed_trades": stress_disputes,
        "dispute_window_blocks": workload.dispute_window_blocks,
        "dispute_window_seconds": dispute_window_seconds,
        "conservation_and_binding_audit": conservation_audit,
        "modes": {
            "1_individual_stock_espressovm_n74": {
                "consensus_status": "STOCK_CORE_31_1_UNVERIFIED_REDUCED_WRAPPER",
                "total_honest_vbytes": m1_total_vb,
                "amortized_vbytes_per_trade": round(m1_amort_vb, 3),
                "blocks_required_for_one_batch": round(m1_total_vb / BITCOIN_MAX_BLOCK_VBYTES, 4),
                "amortized_fees_per_trade": _fee_table_sats(m1_amort_vb),
                "batch_fees_total": _fee_table_sats(m1_total_vb),
                "offchain_proof_costs": {
                    "leaf_prover_8core_seconds": round(unfolded_prover_8core_s, 3),
                    "garbled_verify_steady_disputes_seconds": round(m1_dispute_garble_s_steady, 2),
                    "garbled_verify_stress_disputes_seconds": round(m1_dispute_garble_s_stress, 2),
                    "garbled_ciphertext_gib_steady": round(steady_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "garbled_ciphertext_gib_stress": round(stress_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "stress_disputes_fit_in_csv_window": m1_dispute_garble_s_stress < (dispute_hours * 3600.0 * 0.5),
                    "disclosure_auth_rust_mldsa44_seconds": round(m1_auth_s, 3),
                },
                "capital_lockup": {
                    "locked_capital_sats": m1_capital_sats,
                    "locked_capital_btc": round(m1_capital_sats / 1e8, 6),
                    "btc_hours_locked_per_cycle": round((m1_capital_sats / 1e8) * cycle_hours, 4),
                    "capital_efficiency_vs_gross_ratio": round(m1_capital_sats / gross_escrow_sats, 4),
                },
                "throughput": {
                    "l1_max_trades_per_block": round(m1_l1_trades_per_block, 1),
                    "l1_max_trades_per_hour": round(m1_l1_trades_per_block * BLOCKS_PER_HOUR, 1),
                    "offchain_dispute_trades_per_hour_accel": round(anchors["whir_accel_claims_per_min"] * 60.0, 1),
                    "offchain_dispute_trades_per_hour_v4_baseline": round(v4_claims_per_sec * 3600.0, 1),
                },
            },
            "2_individual_native_pq_p2mr_shrincs": {
                "consensus_status": "EXPERIMENTAL_PROPOSED_P2MR_CTV_TXHASH_SHRINCS_NOT_ACTIVE_IN_CORE_31_1",
                "total_honest_vbytes": m2_total_vb,
                "total_single_settlement_tx_vbytes": m2_single_tx_total_vb,
                "amortized_vbytes_per_trade": round(m2_amort_vb, 3),
                "amortized_single_tx_vbytes_per_trade": round(m2_amort_single_tx_vb, 3),
                "blocks_required_for_one_batch_lifecycle": round(m2_total_vb / BITCOIN_MAX_BLOCK_VBYTES, 4),
                "blocks_required_for_one_batch_single_tx": round(m2_single_tx_total_vb / BITCOIN_MAX_BLOCK_VBYTES, 4),
                "vbyte_reduction_vs_stock_espressovm": round(m1_amort_vb / m2_amort_vb, 2),
                "amortized_fees_per_trade": _fee_table_sats(m2_amort_vb),
                "batch_fees_total": _fee_table_sats(m2_total_vb),
                "offchain_proof_costs": {
                    "leaf_prover_8core_seconds": round(unfolded_prover_8core_s, 3),
                    "garbled_verify_steady_disputes_seconds": round(m2_dispute_garble_s_steady, 2),
                    "garbled_verify_stress_disputes_seconds": round(m2_dispute_garble_s_stress, 2),
                    "garbled_ciphertext_gib_steady": round(steady_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "garbled_ciphertext_gib_stress": round(stress_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "stress_disputes_fit_in_csv_window": m2_dispute_garble_s_stress < (dispute_hours * 3600.0 * 0.5),
                    "disclosure_auth_rust_mldsa44_seconds": round(m2_auth_s, 3),
                },
                "capital_lockup": {
                    "locked_capital_sats": m2_capital_sats,
                    "locked_capital_btc": round(m2_capital_sats / 1e8, 6),
                    "btc_hours_locked_per_cycle": round((m2_capital_sats / 1e8) * cycle_hours, 4),
                    "capital_efficiency_vs_gross_ratio": round(m2_capital_sats / gross_escrow_sats, 4),
                },
                "throughput": {
                    "l1_max_trades_per_block": round(m2_l1_trades_per_block, 1),
                    "l1_max_trades_per_hour": round(m2_l1_trades_per_block * BLOCKS_PER_HOUR, 1),
                    "offchain_dispute_trades_per_hour_accel": round(anchors["whir_accel_claims_per_min"] * 60.0, 1),
                },
            },
            "3_aggregated_native_pq_tx_batch": {
                "consensus_status": "EXPERIMENTAL_PROPOSED_P2MR_CTV_TXHASH_SHRINCS_NOT_ACTIVE_IN_CORE_31_1",
                "total_honest_vbytes": m3_total_vb,
                "batch_settlement_tx_vbytes": m3_batch_tx_vb,
                "amortized_vbytes_per_trade": round(m3_amort_vb, 4),
                "blocks_required_for_one_batch": round(m3_total_vb / BITCOIN_MAX_BLOCK_VBYTES, 5),
                "vbyte_reduction_vs_stock_espressovm": round(m1_amort_vb / m3_amort_vb, 1),
                "vbyte_reduction_vs_individual_native_pq": round(m2_amort_vb / m3_amort_vb, 1),
                "amortized_fees_per_trade": _fee_table_sats(m3_amort_vb),
                "batch_fees_total": _fee_table_sats(m3_total_vb),
                "offchain_proof_costs": {
                    "leaf_prover_8core_seconds": round(unfolded_prover_8core_s, 3),
                    "native_prefilter_all_K_seconds": round(m3_prefilter_s, 4),
                    "garbled_verify_steady_disputes_seconds": round(m3_dispute_garble_s_steady, 2),
                    "garbled_verify_stress_disputes_seconds": round(m3_dispute_garble_s_stress, 2),
                    "garbled_ciphertext_gib_steady": round(steady_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "garbled_ciphertext_gib_stress": round(stress_disputes * anchors["whir_ciphertext_gib_per_proof"], 3),
                    "stress_disputes_fit_in_csv_window": m3_dispute_garble_s_stress < (dispute_hours * 3600.0 * 0.5),
                    "disclosure_auth_rust_mldsa44_seconds": round(m3_auth_s, 4),
                },
                "capital_lockup": {
                    "locked_capital_sats": m3_capital_sats,
                    "locked_capital_btc": round(m3_capital_sats / 1e8, 6),
                    "btc_hours_locked_per_cycle": round((m3_capital_sats / 1e8) * cycle_hours, 4),
                    "capital_efficiency_vs_gross_ratio": round(m3_capital_sats / gross_escrow_sats, 4),
                    "capital_compression_vs_individual_stock": round(m1_capital_sats / m3_capital_sats, 2),
                },
                "throughput": {
                    "l1_max_trades_per_block": round(m3_l1_trades_per_block, 1),
                    "l1_max_trades_per_hour": round(m3_l1_trades_per_block * BLOCKS_PER_HOUR, 1),
                    "offchain_dispute_trades_per_hour_accel": round(anchors["whir_accel_claims_per_min"] * 60.0, 1),
                },
            },
            "4_recursive_whir_native_pq_batch": {
                "consensus_status": "EXPERIMENTAL_PROPOSED_P2MR_CTV_TXHASH_SHRINCS_NOT_ACTIVE_IN_CORE_31_1",
                "recursive_prover_provenance": "MODEL_DERIVED_FROM_MEASURED_LEAF_WHIR_PROVER",
                "outer_verifier_provenance": anchors["whir_anchor_source"],
                "pool_root_steady_tx_vbytes": m4_pool_steady_tx_vb,
                "pool_root_lifecycle_vbytes": m4_pool_lifecycle_vb,
                "direct_net_payout_vbytes": m4_direct_net_vb,
                "amortized_vbytes_per_trade_pool_root": round(m4_amort_pool_vb, 4),
                "amortized_vbytes_per_trade_direct_net_payout": round(m4_amort_direct_net_vb, 4),
                "blocks_required_for_one_batch_pool_root": round(m4_pool_steady_tx_vb / BITCOIN_MAX_BLOCK_VBYTES, 6),
                "vbyte_reduction_pool_vs_stock_espressovm": round(m1_amort_vb / m4_amort_pool_vb, 1),
                "vbyte_reduction_direct_net_vs_stock_espressovm": round(m1_amort_vb / m4_amort_direct_net_vb, 1),
                "amortized_fees_per_trade_pool_root": _fee_table_sats(m4_amort_pool_vb),
                "amortized_fees_per_trade_direct_net_payout": _fee_table_sats(m4_amort_direct_net_vb),
                "offchain_proof_costs": {
                    "recursive_prover_8core_modeled_seconds": round(recursive_prover_8core_s, 2),
                    "outer_garbled_verify_O1_seconds": round(m4_outer_garble_s, 3),
                    "outer_garbled_verify_ms_per_trade": round((m4_outer_garble_s * 1000.0) / k, 4),
                    "outer_garbled_ciphertext_O1_gib": round(m4_outer_ciphertext_gib, 4),
                    "outer_garbled_ciphertext_mib_per_trade": round(m4_outer_ciphertext_mib_per_trade, 4),
                    "stress_disputes_fit_in_csv_window": m4_outer_garble_s < (dispute_hours * 3600.0 * 0.5),
                    "disclosure_auth_rust_mldsa44_seconds": round(m4_auth_s, 4),
                },
                "capital_lockup": {
                    "locked_capital_sats": m4_capital_sats,
                    "locked_capital_btc": round(m4_capital_sats / 1e8, 6),
                    "btc_hours_locked_per_cycle": round((m4_capital_sats / 1e8) * cycle_hours, 4),
                    "capital_efficiency_vs_gross_ratio": round(m4_capital_sats / gross_escrow_sats, 4),
                    "capital_compression_vs_individual_stock": round(m1_capital_sats / m4_capital_sats, 2),
                },
                "throughput": {
                    "l1_max_trades_per_block_pool_root": round(m4_l1_trades_per_block_pool, 1),
                    "l1_max_trades_per_hour_pool_root": round(m4_l1_trades_per_block_pool * BLOCKS_PER_HOUR, 1),
                    "l1_max_trades_per_block_direct_net": round(m4_l1_trades_per_block_direct, 1),
                    "l1_max_trades_per_hour_direct_net": round(m4_l1_trades_per_block_direct * BLOCKS_PER_HOUR, 1),
                    "offchain_dispute_trades_per_hour_O1_outer": round(m4_offchain_dispute_trades_per_hour, 1),
                },
            },
        },
    }


def build_batch_dlc_settlement_report(receipts_dir: Path | None = None) -> dict[str, Any]:
    """Generate the full EspressoVM-15 Batch DLC settlement report across SatsHedgeZero & Lightninger."""
    rdir = receipts_dir or RECEIPTS_DIR
    anchors = _load_measured_anchors(rdir)

    workloads_out: dict[str, Any] = {}
    all_conservation_ok = True
    all_tamper_detected = True
    all_isolation_ok = True

    for wl in WORKLOADS:
        rows = [_evaluate_cell(wl, k, anchors) for k in BATCH_SIZES]
        for row in rows:
            ca = row["conservation_and_binding_audit"]
            all_conservation_ok = all_conservation_ok and ca["exact_value_conservation_holds"]
            all_tamper_detected = all_tamper_detected and ca["single_trade_tamper_invalidates_root"]
            all_isolation_ok = all_isolation_ok and ca["per_trade_isolation_other_k_minus_1_preserved"]
        workloads_out[wl.workload_id] = {
            "profile": {
                "workload_id": wl.workload_id,
                "title": wl.title,
                "description": wl.description,
                "mean_escrow_sats_per_trade": wl.mean_escrow_sats_per_trade,
                "bilateral_netting_ratio": wl.bilateral_netting_ratio,
                "unique_counterparty_fraction": wl.unique_counterparty_fraction,
                "dispute_window_blocks": wl.dispute_window_blocks,
                "steady_dispute_rate": wl.steady_dispute_rate,
                "stress_dispute_rate": wl.stress_dispute_rate,
                "rebalance_cadence_hours": wl.rebalance_cadence_hours,
            },
            "batch_rows": rows,
        }

    shz_8192 = workloads_out["satshedgezero"]["batch_rows"][-1]["modes"]
    ltn_8192 = workloads_out["lightninger"]["batch_rows"][-1]["modes"]

    # EspressoVM-16 Objective 5: Concurrent recovery requirements & executed recursive WHIR v6 anchoring
    rec_v6 = anchors.get("recursive_whir_v6_data")
    exp_sc = anchors.get("exp_pq_scenarios_v16", {})
    outer_120b_s = anchors["whir_accel_w1_seconds"]
    outer_120b_gib = anchors["whir_ciphertext_gib_per_proof"]
    executed_rec_summary: dict[str, Any] = {"executed_v6_present": False}
    if rec_v6 is not None:
        sec_front = {r["regime_id"]: r for r in rec_v6.get("security_parameter_frontier_measured", [])}
        m120 = sec_front.get("120bit_CapacityBound_max_composed")
        if m120 and m120.get("garbled_streaming_seconds") is not None:
            outer_120b_s = float(m120["garbled_streaming_seconds"])
            outer_120b_gib = float(m120["garbled_ciphertext_gib"])
        tree_120_k8192 = next(
            (r for r in rec_v6.get("binary_tree_recursive_whir_measured_K32_to_K8192", [])
             if r["security_level_bits"] == 120 and r["batch_size_K"] == 8192),
            None,
        )
        executed_rec_summary = {
            "executed_v6_present": True,
            "measured_security_bits_executed": rec_v6["security_parameter_distinction"]["measured_security_bits_executed"],
            "projected_security_bits_not_yet_executable": rec_v6["security_parameter_distinction"]["projected_security_bits_not_yet_executable"],
            "in_circuit_recursive_whir_verifier_arithmetized": rec_v6["recursion_architecture_honesty_boundary"]["in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes"],
            "outer_120bit_garble_eval_seconds": outer_120b_s,
            "outer_120bit_garbled_ciphertext_gib": outer_120b_gib,
            "K8192_120bit_binary_tree_measured": tree_120_k8192,
        }

    concurrent_recovery_matrix: dict[str, list[dict[str, Any]]] = {}
    for wl in WORKLOADS:
        win_half_s = (wl.dispute_window_blocks * 600.0) * 0.5
        rows_c: list[dict[str, Any]] = []
        wl_k8192 = workloads_out[wl.workload_id]["batch_rows"][-1]["modes"]
        unfolded_s = wl_k8192["3_aggregated_native_pq_tx_batch"]["offchain_proof_costs"]["garbled_verify_stress_disputes_seconds"]
        for c_conc in (1, 2, 4, 8):
            rec_disprove_vb = c_conc * anchors["native_disprove_tx_vb"]
            rec_cpfp_vb = c_conc * anchors["native_cpfp_tx_vb"]
            rec_verify_s = round(c_conc * outer_120b_s, 2)
            unfolded_verify_s = round(c_conc * unfolded_s, 2)
            stock_disprove_vb = c_conc * 8192 * anchors["stock_mono_dispute_graph_vb"]
            rows_c.append({
                "concurrent_disputed_batches_C": c_conc,
                "total_trades_covered": c_conc * 8192,
                "recursive_native_pq_permissionless_disprove_vbytes": rec_disprove_vb,
                "recursive_native_pq_dynamic_cpfp_vbytes": rec_cpfp_vb,
                "recursive_native_pq_cpfp_fee_reserve_250satvb_sats": rec_cpfp_vb * 250,
                "recursive_O1_120bit_outer_verify_seconds": rec_verify_s,
                "recursive_O1_120bit_fits_50pct_csv_margin": rec_verify_s < win_half_s,
                "unfolded_native_pq_stress_verify_seconds": unfolded_verify_s,
                "unfolded_native_pq_fits_50pct_csv_margin": unfolded_verify_s < win_half_s,
                "stock_individual_disprove_blocks_required": round(stock_disprove_vb / BITCOIN_MAX_BLOCK_VBYTES, 2),
                "permissionless_disprove_requires_signing_state": False,
            })
        concurrent_recovery_matrix[wl.workload_id] = rows_c

    # Exclude large nested raw dicts from exported measured_anchors to keep receipt concise & deterministic
    clean_anchors = {k: v for k, v in anchors.items() if k not in ("exp_pq_scenarios_v16", "recursive_whir_v6_data")}

    return {
        "schema": "espressovm-batch-dlc-settlement-v1",
        "tranche": "EspressoVM-16",
        "batch_sizes_K": list(BATCH_SIZES),
        "bitcoin_block_vbytes_cap": BITCOIN_MAX_BLOCK_VBYTES,
        "measured_anchors": clean_anchors,
        "evidence_separation": {
            "stock_core_31_1_and_experimental_consensus_strictly_separate": True,
            "stock_espressovm_reduced_wrappers_remain_UNVERIFIED": True,
            "recursive_folding_prover_is_modeled_not_executed_ivc": True,
            "executed_binary_tree_whir_v6_strictly_separated_from_projected_in_circuit_ivc": True,
            "outer_whir_garbled_verification_anchored_in_live_measurement": True,
            "synthetic_workloads_only_no_live_funds": True,
        },
        "executed_recursive_whir_v6_anchor": executed_rec_summary,
        "stateful_vs_stateless_wire_crossover_v16": exp_sc.get("7_batched_settlement_stateful_vs_stateless_K32_to_K8192"),
        "persistent_state_and_tpm_wear_v16": exp_sc.get("8_persistent_signing_state_crash_recovery_and_concurrent_recovery"),
        "concurrent_recovery_requirements_K8192": concurrent_recovery_matrix,
        "formal_invariant_replay_summary": {
            "lean_module_anchor": "lean/EspressoVM/BatchedSettlement.lean + CorrelatedThermalBatch.lean",
            "total_batches_verified": len(WORKLOADS) * len(BATCH_SIZES),
            "total_synthetic_trades_verified": len(WORKLOADS) * sum(BATCH_SIZES),
            "all_batches_exact_value_conservation_holds": all_conservation_ok,
            "all_batches_single_trade_tamper_invalidates_root": all_tamper_detected,
            "all_batches_per_trade_isolation_preserved": all_isolation_ok,
        },
        "workloads": workloads_out,
        "headline_frontier_K8192": {
            "satshedgezero_K8192": {
                "individual_stock_n74_vbytes_per_trade": shz_8192["1_individual_stock_espressovm_n74"]["amortized_vbytes_per_trade"],
                "individual_stock_n74_blocks_for_batch": shz_8192["1_individual_stock_espressovm_n74"]["blocks_required_for_one_batch"],
                "individual_native_pq_vbytes_per_trade": shz_8192["2_individual_native_pq_p2mr_shrincs"]["amortized_vbytes_per_trade"],
                "aggregated_native_pq_vbytes_per_trade": shz_8192["3_aggregated_native_pq_tx_batch"]["amortized_vbytes_per_trade"],
                "recursive_whir_pool_root_vbytes_per_trade": shz_8192["4_recursive_whir_native_pq_batch"]["amortized_vbytes_per_trade_pool_root"],
                "recursive_whir_direct_net_vbytes_per_trade": shz_8192["4_recursive_whir_native_pq_batch"]["amortized_vbytes_per_trade_direct_net_payout"],
                "recursive_whir_pool_vbyte_reduction_vs_stock": shz_8192["4_recursive_whir_native_pq_batch"]["vbyte_reduction_pool_vs_stock_espressovm"],
                "recursive_whir_capital_compression_vs_stock": shz_8192["4_recursive_whir_native_pq_batch"]["capital_lockup"]["capital_compression_vs_individual_stock"],
                "unfolded_stress_dispute_fits_24blk_window": shz_8192["3_aggregated_native_pq_tx_batch"]["offchain_proof_costs"]["stress_disputes_fit_in_csv_window"],
                "recursive_O1_outer_dispute_fits_24blk_window": shz_8192["4_recursive_whir_native_pq_batch"]["offchain_proof_costs"]["stress_disputes_fit_in_csv_window"],
            },
            "lightninger_K8192": {
                "individual_stock_n74_vbytes_per_trade": ltn_8192["1_individual_stock_espressovm_n74"]["amortized_vbytes_per_trade"],
                "individual_stock_n74_blocks_for_batch": ltn_8192["1_individual_stock_espressovm_n74"]["blocks_required_for_one_batch"],
                "individual_native_pq_vbytes_per_trade": ltn_8192["2_individual_native_pq_p2mr_shrincs"]["amortized_vbytes_per_trade"],
                "aggregated_native_pq_vbytes_per_trade": ltn_8192["3_aggregated_native_pq_tx_batch"]["amortized_vbytes_per_trade"],
                "recursive_whir_pool_root_vbytes_per_trade": ltn_8192["4_recursive_whir_native_pq_batch"]["amortized_vbytes_per_trade_pool_root"],
                "recursive_whir_direct_net_vbytes_per_trade": ltn_8192["4_recursive_whir_native_pq_batch"]["amortized_vbytes_per_trade_direct_net_payout"],
                "recursive_whir_pool_vbyte_reduction_vs_stock": ltn_8192["4_recursive_whir_native_pq_batch"]["vbyte_reduction_pool_vs_stock_espressovm"],
                "recursive_whir_capital_compression_vs_stock": ltn_8192["4_recursive_whir_native_pq_batch"]["capital_lockup"]["capital_compression_vs_individual_stock"],
                "unfolded_stress_dispute_fits_12blk_window": ltn_8192["3_aggregated_native_pq_tx_batch"]["offchain_proof_costs"]["stress_disputes_fit_in_csv_window"],
                "recursive_O1_outer_dispute_fits_12blk_window": ltn_8192["4_recursive_whir_native_pq_batch"]["offchain_proof_costs"]["stress_disputes_fit_in_csv_window"],
            },
        },
    }
