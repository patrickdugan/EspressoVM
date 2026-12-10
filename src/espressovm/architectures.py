"""EspressoVM-10 architectural comparison: monolithic vs. decoupled recovery vs. watcher models.

Systematically compares stock-consensus post-quantum BitVM settlement architectures
against each other and against the hypothetical soft-fork comparator, explicitly
accounting for:
  - Bitcoin Core 31.1 consensus and standard-policy limits (201 ops, 3,600 B P2WSH, Taproot NUMS vulnerability)
  - Trust, liveness, availability, and capital-lockup assumptions
  - Disclosure-authority topology (single-host vs. shared-pool vs. independent watcher pools)
  - On-chain vsize, fee overhead, and dispute-window margins
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_SCRIPT_OPS_CONSENSUS,
    estimate_spend_vsize,
)


@dataclass(frozen=True)
class ArchitectureProfile:
    architecture_id: str
    title: str
    stock_consensus_deployable: bool
    quantum_keypath_free: bool
    permissionless_disprove_safe: bool
    pqsb_pool_size_n: int | None
    fits_p2wsh_limits: bool
    p2wsh_script_bytes_max: int
    p2wsh_counted_ops_max: int
    honest_graph_vbytes: int
    dispute_graph_vbytes: int
    capital_lockup_multiplier: float
    min_dispute_window_blocks: int
    recommended_dispute_window_blocks: int
    custody_qualification_status: str
    trust_assumptions: tuple[str, ...]
    availability_assumptions: tuple[str, ...]
    disclosure_assumptions: tuple[str, ...]
    capital_and_fee_tradeoffs: tuple[str, ...]
    blocking_limitations: tuple[str, ...]


def build_architecture_comparison(watcher_count: int = 3) -> dict:
    """Build deterministic comparative evaluation for Item #5."""
    if watcher_count < 2:
        raise ValueError("watcher_count must be >= 2")

    # Computed exact P2WSH spend vsizes using EspressoVM static accounting
    l80_standalone_vb = estimate_spend_vsize(2686, 8, 3, (56,) + (59,) * 7)
    r74_reserve_vb = estimate_spend_vsize(3573, 8, 3, (56,) + (59,) * 7, (32, 32, 1))
    r74_assert_vb = estimate_spend_vsize(3578, 8, 3, (56,) + (59,) * 7, (1, 32, 32, 1))
    r48_assert_vb = estimate_spend_vsize(2496, 9, 3, (56,) + (59,) * 8, (1, 32, 32, 1))
    bare_hashlock_assert_vb = 195  # 1-in 1-out P2WSH hash-lock + CSV assertion without PQSB

    # In-script M-of-1 P2WSH watcher script size lower bound (M distinct n=113 pools + branch opcodes)
    in_script_multi_watcher_bytes = watcher_count * 2686 + (watcher_count - 1) * 4
    in_script_multi_watcher_ops = watcher_count * 201 + (watcher_count - 1) * 3

    profiles = [
        ArchitectureProfile(
            architecture_id="monolithic_dual_pool_n74",
            title="Monolithic Dual-Pool Wrapper (422 / 224 at n=74 + L80 Holding)",
            stock_consensus_deployable=True,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=74,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=3578,
            p2wsh_counted_ops_max=199,
            honest_graph_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb,
            dispute_graph_vbytes=154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb + 220,
            capital_lockup_multiplier=1.0,
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            custody_qualification_status="UNVERIFIED",
            trust_assumptions=(
                "No ECC signing authority required for post-quantum custody if PQSB assumptions hold.",
                "Slashing/recovery is permissioned to the holder(s) of the recovery-branch PQSB opening secrets.",
                "Claimant and recovery authority must remain honest about pre-committed destination outputs.",
            ),
            availability_assumptions=(
                "Signer must remain online with GPU/multi-core SHA-256 hardware capable of solving ~45x-68x harder n=74 pools before CSV expiry.",
                "Must survive fee spikes and miner censorship via CPFP/RBF without disclosing a second conflicting PQSB spend.",
            ),
            disclosure_assumptions=(
                "Assertion wrapper shares ONE recovery commitment pool across case 0 and case 1; requires globally linearizable one-time disclosure.",
                "Local SQLite reservation alone is insufficient under cross-host failover or storage rollback.",
                "Multi-block BitVM dispute windows (24-144 blocks) expose disclosed openings longer than 1-block mempool windows.",
            ),
            capital_and_fee_tradeoffs=(
                "Minimal principal lockup (1.0x principal + dispute bond).",
                "Large on-chain footprint (~4,200+ vB honest path, ~6.4x soft-fork comparator).",
                "High signing work penalty (~5.5-6.1 bits / ~45-68x vs published n=113).",
            ),
            blocking_limitations=(
                "Remains UNVERIFIED: no full Bitcoin Core EvalScript refinement or concrete quantum QROM bound.",
                "Shared recovery pool across assertion cases lacks multi-disclosure security proof.",
                "Permissioned slashing (not permissionless disprove).",
            ),
        ),
        ArchitectureProfile(
            architecture_id="decoupled_two_stage_recovery",
            title="Decoupled Two-Stage Recovery (Hash-Lock/CSV Assertion -> Standalone Published n=113 Vault)",
            stock_consensus_deployable=True,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=2686,
            p2wsh_counted_ops_max=201,
            honest_graph_vbytes=154 + bare_hashlock_assert_vb + l80_standalone_vb,
            dispute_graph_vbytes=154 + bare_hashlock_assert_vb + l80_standalone_vb + 220,
            capital_lockup_multiplier=1.0,
            min_dispute_window_blocks=12,
            recommended_dispute_window_blocks=72,
            custody_qualification_status="BLOCKED_COVENANT_FRONT_RUNNING_GAP",
            trust_assumptions=(
                "Eliminates reduced-pool shrinkage: holding/recovery vaults use published n=113 (422) layout.",
                "CRITICAL TRUST GAP: without keyless covenants (CTV/TXHASH), the intermediate hash-lock disprove script CANNOT constrain its output scriptPubKey.",
                "To prevent mempool front-running theft of the revealed WHIR reject_label, either (a) an ECC presigned tx gates the assertion (breaks under ECC loss), or (b) a trusted miner/private relay mines the disprove tx without stealing it, or (c) PQSB gates the assertion (collapsing back into the monolithic 201-op frontier).",
            ),
            availability_assumptions=(
                "Published n=113 solving is ~45-68x faster than n=74, substantially easing signing liveness once funds reach the standalone holding vault.",
                "Adds an extra confirmation hop (assertion -> holding -> terminal), increasing mempool pinning exposure.",
            ),
            disclosure_assumptions=(
                "Cleanly separates honest and recovery holding vaults into disjoint standalone n=113 commitment pools (no shared recovery pool across assertion subcases).",
                "Each standalone holding vault still requires globally linearizable one-time disclosure and rollback-resistant reservation.",
            ),
            capital_and_fee_tradeoffs=(
                "Lower on-chain footprint (1,567 vB honest path, ~2.7x smaller than monolithic n=74).",
                "Avoids the 45-68x reduced-pool signing work blowup.",
                "Security fails closed on the unauthenticated assertion UTXO under adversarial mempool front-running.",
            ),
            blocking_limitations=(
                "Unauthenticated SHA256(reject_label) disprove leaf is front-runnable by any mempool observer or dishonest claimant under stock consensus.",
                "Adding ECC presigning to bind assertion outputs forfeits post-ECC-loss safety.",
            ),
        ),
        ArchitectureProfile(
            architecture_id="independent_watchers_in_script_p2wsh",
            title=f"In-Script 1-of-{watcher_count} Independent PQSB Watchers (Single P2WSH UTXO)",
            stock_consensus_deployable=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=False,
            p2wsh_script_bytes_max=in_script_multi_watcher_bytes,
            p2wsh_counted_ops_max=in_script_multi_watcher_ops,
            honest_graph_vbytes=0,
            dispute_graph_vbytes=0,
            capital_lockup_multiplier=1.0,
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            custody_qualification_status="INFEASIBLE_STOCK_P2WSH_LIMITS",
            trust_assumptions=(
                f"1-of-{watcher_count} honest online watcher assumption for slashing.",
                "Cannot fit inside stock Bitcoin Core P2WSH limits (3,600 B / 201 ops).",
            ),
            availability_assumptions=(
                "N/A — script violates Bitcoin Core consensus 201-op limit and standard 3,600 B witnessScript limit.",
            ),
            disclosure_assumptions=(
                "Would isolate each watcher into its own independent PQSB commitment pool if consensus allowed larger scripts.",
            ),
            capital_and_fee_tradeoffs=(
                f"Requires >= {in_script_multi_watcher_bytes} B and >= {in_script_multi_watcher_ops} counted ops for M={watcher_count} standalone pools.",
                "Moving multi-watcher leaves into Tapscript (BIP 342) lifts op/byte limits ONLY by introducing a Taproot key path whose NUMS internal key is vulnerable to quantum ECDLP.",
            ),
            blocking_limitations=(
                f"Exceeds stock P2WSH 3,600 B limit ({in_script_multi_watcher_bytes} B) and 201-op consensus limit ({in_script_multi_watcher_ops} ops).",
                "Taproot/Tapscript alternative is NOT quantum-keypath-free under secp256k1 ECDLP compromise (requires P2MR soft fork).",
            ),
        ),
        ArchitectureProfile(
            architecture_id="independent_watchers_segregated_vaults",
            title=f"Independently Authorized Watchers via {watcher_count} Segregated Pre-Funded P2WSH Vaults",
            stock_consensus_deployable=True,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=2686,
            p2wsh_counted_ops_max=201,
            honest_graph_vbytes=watcher_count * (154 + l80_standalone_vb),
            dispute_graph_vbytes=watcher_count * (154 + l80_standalone_vb + 220),
            capital_lockup_multiplier=float(watcher_count),
            min_dispute_window_blocks=12,
            recommended_dispute_window_blocks=72,
            custody_qualification_status="UNVERIFIED",
            trust_assumptions=(
                f"Distributes liveness across {watcher_count} independent watcher operators (each controlling a distinct standalone n=113 PQSB vault or reimbursement bond).",
                "Eliminates single-host availability failure for watcher reimbursement/bounty vaults.",
                "Still CANNOT enforce permissionless covenant-bound slashing of a single shared principal UTXO without either a monolithic wrapper or trusted federation.",
            ),
            availability_assumptions=(
                f"Any 1-of-{watcher_count} online watchers can execute its own standalone n=113 vault without reduced-pool slowdown.",
                "Requires synchronized monitoring across watchers to avoid redundant fee-bidding races.",
            ),
            disclosure_assumptions=(
                f"Each of the {watcher_count} watchers maintains its own isolated one-time disclosure ledger; compromise or rollback of one watcher's storage does NOT leak another watcher's commitment pool.",
                "Wait-time disclosure exposure remains bounded by dispute window length for whichever watcher broadcasts.",
            ),
            capital_and_fee_tradeoffs=(
                f"Linear capital lockup overhead: {watcher_count}.0x locked collateral/reimbursement liquidity compared to monolithic principal custody.",
                f"Linear on-chain funding/reclaim footprint: {watcher_count}x standalone P2WSH lifecycle transactions.",
                "Preserves full published n=113 signing speed (no 45-68x reduced-pool penalty).",
            ),
            blocking_limitations=(
                "Does not provide trustless single-principal multi-watcher slashing under stock consensus (reimbursement/bond model only).",
                "Each standalone n=113 vault still lacks a concrete quantum security proof (HASH160 <= 80-bit preimage ceiling) and global rollback-resistant egress proof.",
            ),
        ),
        ArchitectureProfile(
            architecture_id="softfork_comparator_p2mr_shrincs_ctv",
            title="Soft-Fork Research Comparator (P2MR + SHRINCS + Keyless Covenant CTV/TXHASH)",
            stock_consensus_deployable=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=True,
            pqsb_pool_size_n=None,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=96,
            p2wsh_counted_ops_max=6,
            honest_graph_vbytes=154 + 260 + 260,
            dispute_graph_vbytes=154 + 260 + 220,
            capital_lockup_multiplier=1.0,
            min_dispute_window_blocks=6,
            recommended_dispute_window_blocks=24,
            custody_qualification_status="OUT_OF_STOCK_CONSENSUS_COMPARATOR",
            trust_assumptions=(
                "Keyless covenant (CTV/TXHASH) binds disprove output destination permissionlessly: ANY observer who evaluates the garbled WHIR circuit and obtains reject_label can slash without holding signing secrets.",
                "P2MR removes the quantum-vulnerable Taproot key path while keeping MAST script trees.",
            ),
            availability_assumptions=(
                "Deterministic stateless/hybrid PQ signing eliminates probabilistic PQSB trial-search latency.",
                "Any 1-of-N permissionless watcher can broadcast the covenant-bound disprove transaction.",
            ),
            disclosure_assumptions=(
                "Eliminates PQSB commitment-pool disclosure exhaustion.",
                "Compact stateful SHRINCS mode still requires monotonic signing state + stateless fallback verification (PQ-RACE-03).",
            ),
            capital_and_fee_tradeoffs=(
                "1.0x capital lockup; ~674 vB honest graph (~6.4x smaller than monolithic n=74).",
                "Requires a Bitcoin consensus soft fork (not deployable on stock Bitcoin Core 31.1).",
            ),
            blocking_limitations=(
                "Requires Bitcoin consensus soft fork (research comparator only; out of scope for stock-consensus deployment).",
            ),
        ),
    ]

    return {
        "schema": "espressovm-architecture-comparison-v1",
        "watcher_count_parameter": watcher_count,
        "stock_consensus_limits": {
            "max_p2wsh_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
            "max_script_ops_consensus": MAX_SCRIPT_OPS_CONSENSUS,
            "taproot_keypath_quantum_safe": False,
            "taproot_nums_explanation": (
                "Under post-ECC-loss threat models (adversary capable of computing secp256k1 discrete logarithms), "
                "Taproot (BIP 341) NUMS internal keys remain spendable via key-path forgery, bypassing all Tapscript "
                "leaves. Stock-consensus quantum-keypath-free scripts are therefore confined to SegWit v0 P2WSH."
            ),
        },
        "architectures": [asdict(p) for p in profiles],
        "summary_findings": {
            "monolithic_fits_stock_p2wsh_only_with_reduced_pools": True,
            "decoupled_eliminates_pool_shrinkage_but_opens_frontrunning_gap": True,
            "in_script_multi_watcher_p2wsh_infeasible": True,
            "segregated_watcher_vaults_trade_linear_capital_for_liveness_isolation": True,
            "stock_consensus_permissionless_pq_slashing_achieved": False,
        },
    }
