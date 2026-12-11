"""EspressoVM-11 architectural comparison: monolithic vs. decoupled vs. segregated recovery vs. watchers vs. soft-fork comparator.

Systematically evaluates stock-consensus post-quantum BitVM settlement architectures
alongside the minimal keyless-covenant soft-fork architecture (treated explicitly as
a separate consensus-requiring architecture), quantifying:
  - Bitcoin Core 31.1 consensus and standard-policy limits (201 ops, 3,600 B P2WSH, Taproot NUMS vulnerability)
  - Capital lockup multipliers and on-chain fee costs (10 / 50 / 100 sat/vB)
  - Recurring off-chain operating costs (compute/GPU/replicated disclosure cluster envelopes)
  - Additional trust, availability, and disclosure assumptions
  - Exact conditions required to preserve the original funded settlement policy
  - Precise boundary between what stock Bitcoin consensus permits vs. what requires new consensus primitives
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
    is_separate_softfork_architecture: bool
    quantum_keypath_free: bool
    permissionless_disprove_safe: bool
    pqsb_pool_size_n: int | None
    fits_p2wsh_limits: bool
    p2wsh_script_bytes_max: int
    p2wsh_counted_ops_max: int
    honest_graph_vbytes: int
    dispute_graph_vbytes: int
    honest_fee_sats_10_50_100: tuple[int, int, int]
    dispute_fee_sats_10_50_100: tuple[int, int, int]
    capital_lockup_multiplier: float
    capital_requirement_detail: str
    operating_cost_profile: dict[str, str]
    min_dispute_window_blocks: int
    recommended_dispute_window_blocks: int
    custody_qualification_status: str
    required_consensus_primitives: tuple[str, ...]
    policy_preservation_conditions: tuple[str, ...]
    trust_assumptions: tuple[str, ...]
    availability_assumptions: tuple[str, ...]
    disclosure_assumptions: tuple[str, ...]
    capital_and_fee_tradeoffs: tuple[str, ...]
    blocking_limitations: tuple[str, ...]


def _fee_triplet(vbytes: int) -> tuple[int, int, int]:
    return (vbytes * 10, vbytes * 50, vbytes * 100)


def build_architecture_comparison(watcher_count: int = 3) -> dict:
    """Build deterministic EspressoVM-11 comparative evaluation for Item #4."""
    if watcher_count < 2:
        raise ValueError("watcher_count must be >= 2")

    # Computed exact P2WSH spend vsizes using EspressoVM static accounting
    l80_standalone_vb = estimate_spend_vsize(2686, 8, 3, (56,) + (59,) * 7)
    r74_reserve_vb = estimate_spend_vsize(3573, 8, 3, (56,) + (59,) * 7, (32, 32, 1))
    r74_assert_vb = estimate_spend_vsize(3578, 8, 3, (56,) + (59,) * 7, (1, 32, 32, 1))
    bare_hashlock_assert_vb = 195  # 1-in 1-out P2WSH hash-lock + CSV assertion without PQSB

    # In-script M-of-1 P2WSH watcher script size lower bound (M distinct n=113 pools + branch opcodes)
    in_script_multi_watcher_bytes = watcher_count * 2686 + (watcher_count - 1) * 4
    in_script_multi_watcher_ops = watcher_count * 201 + (watcher_count - 1) * 3

    mono_honest_vb = 154 + r74_reserve_vb + r74_assert_vb + l80_standalone_vb
    mono_dispute_vb = mono_honest_vb + 220

    dec_honest_vb = 154 + bare_hashlock_assert_vb + l80_standalone_vb
    dec_dispute_vb = dec_honest_vb + 220

    seg_rec_honest_vb = 154 + bare_hashlock_assert_vb + l80_standalone_vb
    seg_rec_dispute_vb = 154 + bare_hashlock_assert_vb + 220 + l80_standalone_vb

    watch_honest_vb = watcher_count * (154 + l80_standalone_vb)
    watch_dispute_vb = watcher_count * (154 + l80_standalone_vb + 220)

    sf_honest_vb = 154 + 260 + 260
    sf_dispute_vb = 154 + 260 + 220

    profiles = [
        ArchitectureProfile(
            architecture_id="monolithic_dual_pool_n74",
            title="Monolithic Dual-Pool Wrapper (422 / 224 at n=74 + L80 Holding)",
            stock_consensus_deployable=True,
            is_separate_softfork_architecture=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=74,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=3578,
            p2wsh_counted_ops_max=199,
            honest_graph_vbytes=mono_honest_vb,
            dispute_graph_vbytes=mono_dispute_vb,
            honest_fee_sats_10_50_100=_fee_triplet(mono_honest_vb),
            dispute_fee_sats_10_50_100=_fee_triplet(mono_dispute_vb),
            capital_lockup_multiplier=1.0,
            capital_requirement_detail="1.0x principal + claimant/disprove fee bond (~0.002-0.01 BTC for 4.5k vB CPFP spikes)",
            operating_cost_profile={
                "hardware_tier": "Dedicated RTX-class CUDA GPU (uncontended) + 3-replica rollback-resistant disclosure quorum (N=3, Q=2)",
                "estimated_monthly_usd_band": "$450-$900 / month per operator",
                "signing_compute_driver": "52.6x-68.2x reduced-pool penalty (~7.0B-12.6B trials at L79/L80-eq)",
                "onchain_dispute_fee_band_sats": f"{mono_dispute_vb * 10:,}-{mono_dispute_vb * 100:,} sats (10-100 sat/vB)",
            },
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            custody_qualification_status="UNVERIFIED",
            required_consensus_primitives=(),
            policy_preservation_conditions=(
                "Contested inclusion bound holds strictly: watcherSolveLatency + inclusionDelay + reorgDepth < Delta_CSV (ContestedInclusion.lean).",
                "Recovery-branch opening holder remains online with dedicated GPU capacity and commits exact spend bytes via intersecting rollback-free quorum (2*Q > N).",
                "Output destination bound by PQSB recovery spend (no unauthenticated hash-lock theft).",
                "Cryptographic assumptions (HASH160 preimage resistance, BIP-143 RO independence, concrete multi-block QROM bound) hold.",
            ),
            trust_assumptions=(
                "No ECC signing authority required for post-quantum custody if PQSB assumptions hold.",
                "Slashing/recovery is permissioned to the holder(s) of the recovery-branch PQSB opening secrets.",
                "Claimant and recovery authority must remain honest about pre-committed destination outputs.",
            ),
            availability_assumptions=(
                "Dedicated uncontended GPU hardware required to keep L79/L80-eq solving inside tight deadlines (shared-GPU contention causes deadline misses).",
                "Replicated disclosure quorum (at least Q of N replicas online) must be reachable before CSV expiry.",
            ),
            disclosure_assumptions=(
                "Assertion wrapper shares ONE recovery commitment pool across case 0 and case 1; requires globally linearizable one-time disclosure.",
                "Requires strict quorum intersection (2*Q > N) with zero silent storage rollback (ReplicatedDisclosure.lean).",
                "Multi-block BitVM dispute windows (24-144 blocks) widen disclosure exposure beyond 1-block mempool windows.",
            ),
            capital_and_fee_tradeoffs=(
                "Minimal principal lockup (1.0x principal + dispute bond).",
                f"Large on-chain footprint ({mono_honest_vb:,} vB honest / {mono_dispute_vb:,} vB dispute; ~6.4x-7.1x soft-fork comparator).",
                "High signing work penalty (+5.72 to +6.09 bits / 52.6x-68.2x vs published n=113).",
            ),
            blocking_limitations=(
                "Remains UNVERIFIED: no full Bitcoin Core EvalScript refinement or concrete quantum QROM bound (HASH160 <= 80-bit preimage ceiling).",
                "Shared recovery pool across assertion cases lacks multi-disclosure security proof.",
                "Permissioned slashing (not permissionless disprove).",
            ),
        ),
        ArchitectureProfile(
            architecture_id="decoupled_two_stage_recovery",
            title="Decoupled Two-Stage Recovery (Hash-Lock/CSV Assertion -> Standalone Published n=113 Vault)",
            stock_consensus_deployable=True,
            is_separate_softfork_architecture=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=2686,
            p2wsh_counted_ops_max=201,
            honest_graph_vbytes=dec_honest_vb,
            dispute_graph_vbytes=dec_dispute_vb,
            honest_fee_sats_10_50_100=_fee_triplet(dec_honest_vb),
            dispute_fee_sats_10_50_100=_fee_triplet(dec_dispute_vb),
            capital_lockup_multiplier=1.0,
            capital_requirement_detail="1.0x principal + modest fee bond (~1.6k-1.8k vB graph)",
            operating_cost_profile={
                "hardware_tier": "CPU-only SHA-NI host (published n=113 solves in ~2-5 s) + 3-replica disclosure quorum",
                "estimated_monthly_usd_band": "$120-$280 / month",
                "signing_compute_driver": "Avoids 52.6x-68.2x reduced-pool penalty (uses published n=113)",
                "onchain_dispute_fee_band_sats": f"{dec_dispute_vb * 10:,}-{dec_dispute_vb * 100:,} sats (10-100 sat/vB)",
            },
            min_dispute_window_blocks=12,
            recommended_dispute_window_blocks=72,
            custody_qualification_status="BLOCKED_COVENANT_FRONT_RUNNING_GAP",
            required_consensus_primitives=("CTV or TXHASH required to close mempool front-running gap",),
            policy_preservation_conditions=(
                "Within this decoupled bare hash-lock template, the intermediate SHA256(reject_label) assertion UTXO cannot bind its output scriptPubKey under stock consensus.",
                "Preserves policy ONLY under an explicit non-front-running miner/private-relay trust assumption OR a soft-fork covenant.",
            ),
            trust_assumptions=(
                "Eliminates reduced-pool shrinkage: holding/recovery vaults use published n=113 (422) layout.",
                "CRITICAL TRUST GAP: without keyless covenants (CTV/TXHASH), the intermediate hash-lock disprove script CANNOT constrain its output scriptPubKey.",
                "Preventing mempool front-running theft requires either ECC presigning (breaks under ECC loss), a trusted non-MEV miner/private relay, or collapsing back into monolithic PQSB wrappers.",
            ),
            availability_assumptions=(
                "Published n=113 solving is ~52-68x faster than n=74, easing signing liveness once funds reach the standalone holding vault.",
                "Adds an extra confirmation hop (assertion -> holding -> terminal), increasing mempool pinning exposure.",
            ),
            disclosure_assumptions=(
                "Cleanly separates honest and recovery holding vaults into disjoint standalone n=113 commitment pools.",
                "Each standalone holding vault still requires intersecting rollback-free quorum disclosure.",
            ),
            capital_and_fee_tradeoffs=(
                f"Lower on-chain footprint ({dec_honest_vb:,} vB honest path, ~2.7x smaller than monolithic n=74).",
                "Avoids reduced-pool signing blowup.",
                "Fails closed under adversarial mempool front-running (zero-delay principal theft proved in ContestedInclusion.lean).",
            ),
            blocking_limitations=(
                "Unauthenticated SHA256(reject_label) disprove leaf is front-runnable at zero delay under stock consensus.",
                "Adding ECC presigning to bind assertion outputs forfeits post-ECC-loss safety.",
            ),
        ),
        ArchitectureProfile(
            architecture_id="segregated_recovery_custody_p2wsh",
            title="Segregated Recovery Custody (Dedicated Standalone n=113 Recovery Vault + Separated Honest Vault)",
            stock_consensus_deployable=True,
            is_separate_softfork_architecture=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=2686,
            p2wsh_counted_ops_max=201,
            honest_graph_vbytes=seg_rec_honest_vb,
            dispute_graph_vbytes=seg_rec_dispute_vb,
            honest_fee_sats_10_50_100=_fee_triplet(seg_rec_honest_vb),
            dispute_fee_sats_10_50_100=_fee_triplet(seg_rec_dispute_vb),
            capital_lockup_multiplier=1.1,
            capital_requirement_detail="1.0x principal + 0.1x segregated recovery fee/CPFP liquidity reserve",
            operating_cost_profile={
                "hardware_tier": "Two independent CPU SHA-NI clusters (separate honest & recovery N=3, Q=2 disclosure authorities)",
                "estimated_monthly_usd_band": "$240-$500 / month (2 isolated disclosure clusters, no heavy GPU required)",
                "signing_compute_driver": "Standalone published n=113 (<5 s CPU solving, eliminating reduced-pool penalty)",
                "onchain_dispute_fee_band_sats": f"{seg_rec_dispute_vb * 10:,}-{seg_rec_dispute_vb * 100:,} sats (10-100 sat/vB)",
            },
            min_dispute_window_blocks=12,
            recommended_dispute_window_blocks=72,
            custody_qualification_status="BLOCKED_WITHOUT_COVENANT_OR_TRUSTED_RELAY",
            required_consensus_primitives=("CTV or TXHASH required to bind assertion -> segregated recovery vault transition without ECC or trusted relay",),
            policy_preservation_conditions=(
                "Eliminates BOTH the 68x reduced-pool penalty AND the shared recovery pool across assertion cases 0 and 1.",
                "HOWEVER, preserving original funded policy from assertion into the segregated recovery vault still requires either: (a) a keyless covenant (soft fork), OR (b) an explicit trusted miner/private-relay preventing disprove front-running, OR (c) a post-quantum-federated custodial intermediary.",
                "Contested inclusion bound (`delay + reorgDepth < Delta_CSV`) and rollback-free quorum disclosure remain mandatory.",
            ),
            trust_assumptions=(
                "Separates honest-operator custody from recovery-guardian custody across disjoint P2WSH UTXOs and disclosure logs.",
                "Still CANNOT bind the assertion-to-recovery-vault output destination under stock consensus without introducing a trusted relay or re-entering ECC/monolithic limits.",
            ),
            availability_assumptions=(
                "Recovery custodian can sign standalone n=113 spends on commodity SHA-NI CPU in seconds.",
                "Requires an additional on-chain transition hop (disprove -> recovery vault -> terminal payout).",
            ),
            disclosure_assumptions=(
                "Strict cryptographic & operational isolation between honest and recovery commitment pools (zero shared recovery pool).",
                "Each custody domain still requires rollback-free quorum persistence (N=3, Q=2).",
            ),
            capital_and_fee_tradeoffs=(
                "Low capital overhead (1.1x vs 3.0x for segregated multi-watcher reimbursement vaults).",
                f"~2.5x smaller dispute graph than monolithic n=74 ({seg_rec_dispute_vb:,} vs {mono_dispute_vb:,} vB).",
                "Cannot enforce trustless destination binding at the assertion hop under stock Bitcoin consensus.",
            ),
            blocking_limitations=(
                "Assertion-to-recovery-vault handoff hits the exact stock-consensus keyless-covenant gap (front-runnable without private relay or soft fork).",
                "Standalone n=113 vaults remain unproved against concrete multi-block quantum attacks (HASH160 <= 80-bit preimage ceiling).",
            ),
        ),
        ArchitectureProfile(
            architecture_id="independent_watchers_in_script_p2wsh",
            title=f"In-Script 1-of-{watcher_count} Independent PQSB Watchers (Single P2WSH UTXO)",
            stock_consensus_deployable=False,
            is_separate_softfork_architecture=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=False,
            p2wsh_script_bytes_max=in_script_multi_watcher_bytes,
            p2wsh_counted_ops_max=in_script_multi_watcher_ops,
            honest_graph_vbytes=0,
            dispute_graph_vbytes=0,
            honest_fee_sats_10_50_100=(0, 0, 0),
            dispute_fee_sats_10_50_100=(0, 0, 0),
            capital_lockup_multiplier=1.0,
            capital_requirement_detail="N/A — unspendable under stock P2WSH limits",
            operating_cost_profile={
                "hardware_tier": "N/A (consensus-invalid under stock Bitcoin Core 31.1)",
                "estimated_monthly_usd_band": "Infeasible under stock P2WSH",
                "signing_compute_driver": "Blocked at script validation",
                "onchain_dispute_fee_band_sats": "Infeasible (exceeds 201 ops and 3,600 B)",
            },
            min_dispute_window_blocks=24,
            recommended_dispute_window_blocks=144,
            custody_qualification_status="INFEASIBLE_STOCK_P2WSH_LIMITS",
            required_consensus_primitives=("P2MR (quantum-keypath-free MAST) or raised P2WSH op/byte limits",),
            policy_preservation_conditions=(
                "Cannot execute under stock Bitcoin Core 31.1 P2WSH consensus (201-op ceiling) or standard policy (3,600 B ceiling).",
                "Porting multi-watcher leaves into Tapscript (BIP 342) breaks post-ECC-loss safety because Taproot NUMS key paths remain forgeable under quantum ECDLP.",
            ),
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
                f"Requires >= {in_script_multi_watcher_bytes:,} B and >= {in_script_multi_watcher_ops} counted ops for M={watcher_count} standalone pools.",
                "Tapscript alternative is NOT quantum-keypath-free under secp256k1 ECDLP compromise (requires P2MR soft fork).",
            ),
            blocking_limitations=(
                f"Exceeds stock P2WSH 3,600 B limit ({in_script_multi_watcher_bytes} B) and 201-op consensus limit ({in_script_multi_watcher_ops} ops).",
                "Taproot/Tapscript alternative is NOT quantum-keypath-free under secp256k1 ECDLP compromise.",
            ),
        ),
        ArchitectureProfile(
            architecture_id="independent_watchers_segregated_vaults",
            title=f"Independently Authorized Watchers via {watcher_count} Segregated Pre-Funded P2WSH Vaults",
            stock_consensus_deployable=True,
            is_separate_softfork_architecture=False,
            quantum_keypath_free=True,
            permissionless_disprove_safe=False,
            pqsb_pool_size_n=113,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=2686,
            p2wsh_counted_ops_max=201,
            honest_graph_vbytes=watch_honest_vb,
            dispute_graph_vbytes=watch_dispute_vb,
            honest_fee_sats_10_50_100=_fee_triplet(watch_honest_vb),
            dispute_fee_sats_10_50_100=_fee_triplet(watch_dispute_vb),
            capital_lockup_multiplier=float(watcher_count),
            capital_requirement_detail=f"{watcher_count}.0x linear locked collateral/bounty liquidity across {watcher_count} independent P2WSH vaults",
            operating_cost_profile={
                "hardware_tier": f"{watcher_count} independent SHA-NI CPU watcher operators, each running an N=3, Q=2 disclosure quorum",
                "estimated_monthly_usd_band": f"${watcher_count * 120}-${watcher_count * 300} / month aggregate ({watcher_count}x linear scaling)",
                "signing_compute_driver": "Standalone published n=113 (<5 s CPU solving per watcher)",
                "onchain_dispute_fee_band_sats": f"{watch_dispute_vb * 10:,}-{watch_dispute_vb * 100:,} sats aggregate (10-100 sat/vB)",
            },
            min_dispute_window_blocks=12,
            recommended_dispute_window_blocks=72,
            custody_qualification_status="UNVERIFIED",
            required_consensus_primitives=(),
            policy_preservation_conditions=(
                f"Provides 1-of-{watcher_count} independent watcher liveness ONLY for pre-funded watcher reimbursement/bounty vaults — does NOT grant trustless multi-watcher slashing of a single shared principal UTXO.",
                "Preserves per-vault policy only when each vault's watcher satisfies `delay + reorgDepth < Delta_CSV` and rollback-free quorum persistence.",
            ),
            trust_assumptions=(
                f"Distributes liveness across {watcher_count} independent watcher operators (each controlling a distinct standalone n=113 PQSB vault).",
                "Eliminates single-host availability failure for watcher reimbursement/bounty vaults.",
                "Still CANNOT enforce permissionless covenant-bound slashing of a single shared principal UTXO without either a monolithic wrapper or trusted federation.",
            ),
            availability_assumptions=(
                f"Any 1-of-{watcher_count} online watchers can execute its own standalone n=113 vault without reduced-pool slowdown.",
                "Requires synchronized monitoring across watchers to avoid redundant fee-bidding races.",
            ),
            disclosure_assumptions=(
                f"Each of the {watcher_count} watchers maintains its own isolated one-time disclosure ledger; rollback on one watcher does NOT compromise another watcher's commitment pool.",
                "Wait-time disclosure exposure remains bounded by dispute window length for whichever watcher broadcasts.",
            ),
            capital_and_fee_tradeoffs=(
                f"Linear capital lockup overhead: {watcher_count}.0x locked collateral/reimbursement liquidity compared to monolithic principal custody.",
                f"Linear on-chain funding/reclaim footprint: {watcher_count}x standalone P2WSH lifecycle transactions ({watch_honest_vb:,} / {watch_dispute_vb:,} vB).",
                "Preserves full published n=113 signing speed (no 52.6x-68.2x reduced-pool penalty).",
            ),
            blocking_limitations=(
                "Does not provide trustless single-principal multi-watcher slashing under stock consensus (reimbursement/bond model only).",
                "Each standalone n=113 vault still lacks a concrete quantum security proof (HASH160 <= 80-bit preimage ceiling).",
            ),
        ),
        ArchitectureProfile(
            architecture_id="softfork_comparator_p2mr_shrincs_ctv",
            title="Separate Soft-Fork Architecture — Minimal Keyless Covenant Comparator (P2MR + CTV/TXHASH + SHRINCS)",
            stock_consensus_deployable=False,
            is_separate_softfork_architecture=True,
            quantum_keypath_free=True,
            permissionless_disprove_safe=True,
            pqsb_pool_size_n=None,
            fits_p2wsh_limits=True,
            p2wsh_script_bytes_max=96,
            p2wsh_counted_ops_max=6,
            honest_graph_vbytes=sf_honest_vb,
            dispute_graph_vbytes=sf_dispute_vb,
            honest_fee_sats_10_50_100=_fee_triplet(sf_honest_vb),
            dispute_fee_sats_10_50_100=_fee_triplet(sf_dispute_vb),
            capital_lockup_multiplier=1.0,
            capital_requirement_detail="1.0x principal + minimal fee bond (~634-674 vB full graph; ~6.4x-7.1x smaller than monolithic n=74)",
            operating_cost_profile={
                "hardware_tier": "Commodity CPU watcher (no GPU grinding; stateless/permissionless disprove submission)",
                "estimated_monthly_usd_band": "$30-$100 / month per watcher (any 1-of-N observer can slash)",
                "signing_compute_driver": "Deterministic ms-scale hash-based signatures (zero trial search)",
                "onchain_dispute_fee_band_sats": f"{sf_dispute_vb * 10:,}-{sf_dispute_vb * 100:,} sats (10-100 sat/vB)",
            },
            min_dispute_window_blocks=6,
            recommended_dispute_window_blocks=24,
            custody_qualification_status="OUT_OF_STOCK_CONSENSUS_SEPARATE_ARCHITECTURE",
            required_consensus_primitives=(
                "P2MR (Pay-to-Merkle-Root: MAST script trees with NO quantum-vulnerable Taproot key path)",
                "CTV or TXHASH (keyless covenant binding disprove output destination & amount permissionlessly)",
                "Native post-quantum signature opcode (e.g. SHRINCS / SPHINCS+ with >= 128-bit PQ security)",
            ),
            policy_preservation_conditions=(
                "Requires Bitcoin consensus soft fork activating P2MR + CTV/TXHASH + native PQ signatures.",
                "At least 1-of-N permissionless watchers evaluates off-chain Spartan-WHIR garbled verifier and broadcasts the covenant-bound disprove tx with `watcherSolveLatency + inclusionDelay + reorgDepth < Delta_CSV`.",
                "If compact stateful SHRINCS mode is used for cooperative/honest payout, monotonic signing state + stateless fallback verification (PQ-RACE-03) remain mandatory.",
            ),
            trust_assumptions=(
                "Keyless covenant (CTV/TXHASH) binds disprove output destination permissionlessly: ANY observer who obtains reject_label can slash without holding signing secrets.",
                "P2MR removes the quantum-vulnerable Taproot key path while keeping MAST multi-leaf script trees.",
            ),
            availability_assumptions=(
                "Deterministic stateless/hybrid PQ signing eliminates probabilistic PQSB trial-search latency and GPU contention risk.",
                "Any 1-of-N permissionless watcher can broadcast the covenant-bound disprove transaction.",
            ),
            disclosure_assumptions=(
                "Eliminates PQSB commitment-pool disclosure exhaustion and shared-recovery-pool hazards.",
                "Compact stateful SHRINCS mode still requires monotonic signing state + stateless fallback audit (PQ-RACE-03).",
            ),
            capital_and_fee_tradeoffs=(
                f"1.0x capital lockup; {sf_honest_vb} vB honest / {sf_dispute_vb} vB dispute (~6.4x-7.1x smaller than monolithic n=74).",
                "Not deployable on unmodified Bitcoin Core 31.1 (separate soft-fork architecture).",
            ),
            blocking_limitations=(
                "Requires Bitcoin consensus soft fork (out of scope for stock-consensus deployment; analyzed strictly as a separate comparator architecture).",
            ),
        ),
    ]

    return {
        "schema": "espressovm-architecture-comparison-v4",
        "tranche": "EspressoVM-13",
        "watcher_count_parameter": watcher_count,
        "scope_restriction_to_modeled_architectures": {
            "restricted_to_modeled_architectures_only": True,
            "avoids_universal_stock_consensus_impossibility_claims": True,
            "statement": (
                "All feasibility, latency, fee, capital, availability, and security-gap conclusions in this "
                "report apply strictly to the six explicitly modeled architectures (SegWit v0 P2WSH dual-pool "
                "PQSB wrappers, decoupled bare hash-lock assertion, segregated standalone recovery custody, "
                "in-script and segregated multi-watcher P2WSH vaults, and the separate P2MR + CTV/TXHASH + "
                "native PQ-signature soft-fork comparator). We explicitly make NO universal impossibility "
                "claim about every conceivable stock-consensus Bitcoin construction outside these modeled templates."
            ),
        },
        "stock_consensus_limits": {
            "max_p2wsh_script_bytes": MAX_P2WSH_SCRIPT_BYTES,
            "max_script_ops_consensus": MAX_SCRIPT_OPS_CONSENSUS,
            "taproot_keypath_quantum_safe": False,
            "taproot_nums_explanation": (
                "Under post-ECC-loss threat models (adversary capable of computing secp256k1 discrete logarithms), "
                "Taproot (BIP 341) NUMS internal keys remain spendable via key-path forgery, bypassing all Tapscript "
                "leaves. Within the modeled architectures, quantum-keypath-free scripts are confined to SegWit v0 P2WSH."
            ),
        },
        "quantified_frontier_dimensions": {
            "monolithic_dual_pool_n74": {
                "settlement_latency_envelope": "Off-chain WHIR prefilter (~0.5-3 ms) + 64 MiB streaming garble/eval (~60-267 s) + BFT disclosure (N=4/Q=3 ~102 ms, N=7/Q=5 ~181 ms) + reduced n=74 GPU signing (11.8-18.9 s unloaded mean; collapses under 180 MHz host throttling) + on-chain inclusion + k-confirmation finality (k*10 min).",
                "capital_lockup_multiplier": 1.0,
                "authorization_availability_model": "Permissioned to recovery-branch PQSB opening authority; BFT quorum availability requires >= Q online honest replicas (N=4/Q=3 tolerates f=1 crash/Byzantine fault; N=7/Q=5 tolerates f=2).",
                "transaction_fees_sats_10_50_100_satvb": {
                    "honest": list(_fee_triplet(mono_honest_vb)),
                    "dispute": list(_fee_triplet(mono_dispute_vb)),
                },
                "explicit_finality_assumptions": "Parameterized k-confirmation finality (GlobalChainSettlement.lean): recovery confirmation at depth >= k survives only bounded reorgs depth < k without compounding below confH; shared block capacity couples concurrent claim liveness.",
            },
            "softfork_comparator_p2mr_shrincs_ctv": {
                "settlement_latency_envelope": "Off-chain WHIR prefilter (~0.5-3 ms) + 64 MiB streaming garble/eval (~60-267 s) + deterministic ms-scale native PQ signing (no GPU trial-search grinding) + on-chain inclusion + k-confirmation finality (k*10 min).",
                "capital_lockup_multiplier": 1.0,
                "authorization_availability_model": "Permissionless 1-of-N disprove submission via keyless covenant (any observer holding reject_label can slash without custody secrets); cooperative/honest compact stateful SHRINCS retains monotonic-state + stateless-fallback obligations.",
                "transaction_fees_sats_10_50_100_satvb": {
                    "honest": list(_fee_triplet(sf_honest_vb)),
                    "dispute": list(_fee_triplet(sf_dispute_vb)),
                },
                "explicit_finality_assumptions": "Identical shared-chain k-confirmation finality premise (depth < k), Delta_CSV censorship margin, and shared per-block capacity constraints as stock-consensus architectures (GlobalChainSettlement.lean).",
            },
        },
        "native_destination_binding_vs_timely_inclusion": {
            "guarantees_enabled_by_native_destination_binding": [
                "Permissionless disprove slashing: CTV/TXHASH enforces `destinationBound = true` on the disprove transaction output scriptPubKey and payout amount without requiring secret signing keys.",
                "Eliminates zero-delay mempool front-running theft on bare SHA256(reject_label) disprove leaves (closing `ContestedInclusion.missing_destination_binding_permits_zero_delay_frontrun`).",
                "Decouples disprove slashing from the single-holder recovery commitment pool, eliminating shared-recovery-pool multi-disclosure hazards in the modeled assertion wrapper.",
                "Combined with P2MR + native >= 128-bit PQ opcodes, enables compact multi-watcher MAST trees (~6.4x-7.1x smaller vBytes) and removes reduced-pool trial-search grinding and OP_HASH160's 80-bit preimage ceiling.",
            ],
            "guarantees_still_dependent_on_timely_inclusion": [
                "Absence of sustained Delta_CSV-block miner censorship: native destination binding NEVER prevents consensus-legal empty-block mining (`GlobalChainSettlement.global_regtest_260000_sat_censorship_preserved`).",
                "Parameterized k-confirmation finality (`depth < k`): an exact depth-k reorganization evicts a k-confirmed recovery in BOTH stock and soft-fork architectures (`GlobalChainSettlement.global_unbounded_reorg_breaks_k_finality`).",
                "Shared block-capacity liveness under concurrent claim congestion (`GlobalChainSettlement.global_shared_capacity_couples_concurrent_liveness`) and correlated multi-claim reorg eviction (`global_correlated_reorg_couples_multi_claim_eviction`).",
                "Timely off-chain Spartan-WHIR proof verification (queueing delay + shared-host contention) and sufficient fee-bidding (CPFP/RBF) before CSV expiry.",
            ],
        },
        "conditional_safety_envelope_comparison": {
            "softfork_kept_strictly_separate_comparator": True,
            "transaction_inclusion_assumptions_accounted_in_both_architectures": True,
            "shared_transaction_inclusion_assumptions_both_architectures": [
                "Strict contested-inclusion margin `watcherSolveLatency + inclusionDelay + reorgDepth < Delta_CSV` (SmallStepSettlement.smallstep_conditional_settlement_safety, ContestedInclusion.contested_recovery_preserves_principal).",
                "Parameterized k-confirmation finality premise (`depth < k` without compounding below `confH`, `GlobalChainSettlement.global_bounded_reorg_finality_preserves_principal`); exact depth-`k` reorgs break `k`-finality in BOTH architectures (`global_unbounded_reorg_breaks_k_finality`).",
                "Absence of sustained miner censorship across `Delta_CSV` consecutive blocks and sufficient shared per-block inclusion capacity under concurrent claim spikes (`global_regtest_260000_sat_censorship_preserved`, `global_shared_capacity_couples_concurrent_liveness`).",
                "At least one online watcher executing off-chain Spartan-WHIR proof verification (accounting for multi-claim queueing delay) and broadcasting the disprove spend before dispute expiry.",
            ],
            "additional_assumptions_required_by_stock_consensus_espressovm": [
                "Probabilistic reduced-pool trial-search convergence (`n=74`: 52.6x-68.2x penalty) within dispute deadlines despite exponential tail variance and exclusive-GPU availability requirements.",
                "Permissioned availability of the recovery-branch PQSB opening holder (within the modeled P2WSH templates, no permissionless 1-of-N slashing).",
                "Byzantine-resilient replicated disclosure quorum (`N=4, Q=3, f=1` or `N=7, Q=5, f=2`, `2Q > N+f`, `Q <= N-f`) with physical hardware-backed monotonic counters (TPM/HSM) against silent storage rollback (simulated monotonic storage provides no physical hardware root-of-trust).",
                "Undischarged multi-disclosure safety of the shared recovery pool and concrete multi-block quantum resistance under `OP_HASH160`'s 80-bit preimage ceiling.",
            ],
            "assumptions_eliminated_by_separate_softfork_comparator": [
                "Zero-delay mempool front-running theft (`CTV`/`TXHASH` enforces `destinationBound = true` permissionlessly without secret signing keys).",
                "Quantum-vulnerable Taproot NUMS key path (`P2MR` enables multi-watcher MAST trees with no ECC internal key).",
                "Reduced-pool trial-search grinding, GPU contention, and `OP_HASH160`'s 80-bit preimage ceiling (native `>= 128`-bit PQ signature opcodes + 256-bit witness commitments).",
                "One-time commitment pool exhaustion if stateless native PQ signatures are deployed (compact stateful `SHRINCS` still retains monotonic-state + stateless-fallback obligations per PQ-RACE-03).",
            ],
        },
        "epistemic_provenance_classification": {
            "follows_from_checked_lean_proofs": [
                "Global shared-chain policy immutability, outpoint disjointness, parameterized `k`-confirmation finality under bounded reorgs (`depth < k`), exact depth-`k` eviction counterexample, and the shared-chain safety-vs-liveness isolation dichotomy (`GlobalChainSettlement.lean`).",
                "BFT quorum intersection (`2Q > N+f` -> shared honest replica), availability (`Q <= N-f`), `N=4/Q=3` & `N=7/Q=5` instantiations, equivocation breaking `N=3/Q=2` (at `f=1`) and `N=4/Q=3` (at `2 > f`), and epoch-reconfiguration handover safety (`ByzantineDisclosure.lean`).",
                "Single-claim small-step & independent multi-claim policy isolation (`SmallStepSettlement.lean`), consensus CSV maturity & UTXO mutual exclusion, tightness of inclusion/reorg/destination-binding/availability bounds (`ContestedInclusion.lean`), and the formalized 260,000-sat censorship trace.",
                "CFT quorum intersection (`2Q > N`), exact-byte recovery, minority-partition separation, and rollback/split-brain counterexamples (`ReplicatedDisclosure.lean`), plus conditional 8-pos arrangement bounds & CScriptNum/altstack refinement (`ArrangementBounds.lean`, `ScriptRefinement.lean`).",
            ],
            "depends_on_architectural_or_empirical_model": [
                "Static P2WSH byte/op accounting (`0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; modeled in-script 1-of-3 P2WSH overflows at `8,066 B / 609 ops`).",
                "Quantified fee-vB, capital-lockup multiplier, settlement latency, authorization availability, and monthly OpEx comparisons across the 6 modeled architectures.",
                "3-seed pooled `count.cc` simulation parity (`0/104` mismatches vs upstream, `BEST=1 == BEST=0`) and locally measured solver rates vs upstream hardware extrapolations.",
                "Isolated Bitcoin Core 31.1 regtest controls (`boundaries`, `wrapper-refinement`, `liveness`, `liveness-v2`, `liveness-v3`, and `liveness-v4` dedicated GPU gate + `n=72` CPU-verifiable published control with separated success-only vs KM cohort quantiles).",
                "Live multi-process loopback TCP disclosure services (CFT `N=3/Q=2`, BFT `N=4/Q=3` & `N=7/Q=5` with Ed25519 certificates, fraud proofs, Epoch 1->2 handover, and explicitly labeled simulated monotonic storage) and external `whir-bitvm@c2060240` 64 MiB streaming + multi-claim scheduling benchmarks.",
            ],
            "remains_conjectural_or_unproved": [
                "Concrete fault-tolerant quantum security against reduced-pool PQSB wrappers under multi-block BitVM dispute windows and `OP_HASH160`'s 80-bit preimage ceiling (`6/6` remain `UNVERIFIED`).",
                "Complete mechanization of Bitcoin Core's full C++ `EvalScript` interpreter and BIP-143 sighash serialization.",
                "Physical hardware rollback immunity (real TPM 2.0 NV / FIPS HSM monotonic counters) and full asynchronous/partial-synchrony BFT view-change SMR liveness against adaptive network adversaries.",
                "Dedicated uncontended GPU `n >= 72` reduced-wrapper `224/422 n=74` completion lower bounds (blocked by shared-host GPU throttling in hardware gate) and feasibility of unmodeled novel stock-consensus constructions.",
                "Mainnet adversarial miner censorship economics, fee-market spike dynamics, and soft-fork activation feasibility for `P2MR + CTV/TXHASH + native PQ signatures`.",
            ],
        },
        "stock_consensus_frontier_matrix": {
            "scope_note": "Strictly characterizes the six modeled architectures; makes no universal impossibility claim over unmodeled stock-consensus constructions.",
            "permitted_in_modeled_stock_consensus_architectures": [
                "Quantum-keypath-free standalone P2WSH vaults (published n=113 L64-L80 solving in seconds on CPU/GPU).",
                "Syntactically standard dual-pool P2WSH wrappers at reduced pools (n=74 for 8-pos 422/224, n=56/48 for 9-pos 424).",
                "Relative CSV dispute delays and 32-byte SHA256(reject_label) off-chain WHIR disprove hash-locks.",
                "Off-chain replicated disclosure authorities (CFT N=3/Q=2; BFT N=4/Q=3 & N=7/Q=5 with Ed25519 certificates) conditional on hardware-backed rollback protection.",
                "Segregated watcher bounty/reimbursement vaults at linear M*x capital and fee overhead.",
            ],
            "enabled_in_modeled_softfork_comparator_only": [
                "Permissionless destination-bound disprove slashing in the modeled BitVM3 disprove leaf (via CTV or TXHASH keyless covenant).",
                "Compact quantum-keypath-free multi-watcher MAST script trees (via P2MR soft fork).",
                "Eliminating PQSB trial-search grinding, one-time pool exhaustion, and OP_HASH160's 80-bit Grover preimage ceiling (via native >= 128-bit PQ signature opcodes & 256-bit witness commitments).",
            ],
        },
        "architectures": [asdict(p) for p in profiles],
        "summary_findings": {
            "restricted_to_modeled_architectures_only": True,
            "monolithic_fits_stock_p2wsh_only_with_reduced_pools": True,
            "decoupled_eliminates_pool_shrinkage_but_opens_frontrunning_gap": True,
            "segregated_recovery_still_requires_covenant_or_trusted_relay": True,
            "in_script_multi_watcher_p2wsh_infeasible": True,
            "segregated_watcher_vaults_trade_linear_capital_for_liveness_isolation": True,
            "stock_consensus_permissionless_pq_slashing_achieved_in_modeled_designs": False,
            "minimal_keyless_covenant_comparator_kept_separate_architecture": True,
            "inclusion_and_finality_assumptions_required_in_both_stock_and_softfork": True,
        },
    }
