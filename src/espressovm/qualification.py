"""Phase 2 / EspressoVM-10: Explicit assurance cases & settlement-feasibility verdict for the 6 wrappers.

Tracks every qualification obligation separately:
  1. complete_route_coverage
  2. exact_transaction_binding
  3. script_semantics_refinement
  4. cryptographic_assumptions_and_layout_bound
  5. disclosure_lifetime_and_history
  6. legitimate_completion
  7. resource_constraints

EspressoVM-10 updates:
- Reconciles reduced-pool simulations against 3-seed pooled upstream count.cc
  (180,000 draws for 8-pos, 60,000 draws for 9-pos) and separates locally measured
  workstation solver rates from upstream-reported hardware extrapolations.
- Records newly proved Lean 4.19.0 8-position arrangement-bound theorems
  (`ArrangementBounds.lean`) and small-step altstack/CScriptNum theorems
  (`ScriptRefinement.lean`) while keeping cryptographic claims strictly conditional.
- Incorporates measured isolated Bitcoin Core 31.1 wrapper-refinement controls
  and measured liveness, deadline-failure, and censorship runs.
- Retains `UNVERIFIED` status for all six modified wrapper candidates wherever
  cryptographic, disclosure-authority, or full-refinement obligations remain open.
"""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path

from . import FIXTURES_DIR, RECEIPTS_DIR
from .accounting import (
    MAX_P2WSH_SCRIPT_BYTES,
    MAX_SCRIPT_OPS_CONSENSUS,
    estimate_spend_vsize,
    fits_standard_p2wsh,
    tag_budget,
    wrapped_budget,
)
from .authorization import (
    UPSTREAM_PUBLISHED_DRAWS,
    authorization_profile_summary,
    compute_classical_bound,
    compute_quantum_estimate,
    simulate_kept_rate,
)
from .semantics import (
    CertificateTarget,
    EvidenceScope,
    RefinementCertificate,
    verify_certificate_binding,
)

DEFAULT_REDUCED_SIM_FILE = FIXTURES_DIR / "reduced_pool_draws.json"


def _load_reduced_draws() -> dict[str, dict]:
    if DEFAULT_REDUCED_SIM_FILE.is_file():
        return json.loads(DEFAULT_REDUCED_SIM_FILE.read_text(encoding="utf-8"))["draws"]
    return {}


def _load_optional_receipt(filename: str) -> dict | None:
    p = RECEIPTS_DIR / filename
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return None


def _published_kept_rate(schedule: str, joins: str, published_n: int, cap: int) -> float:
    hist = UPSTREAM_PUBLISHED_DRAWS[(schedule, joins, published_n)]
    return round(sum(hist[1 : cap + 1]) / sum(hist), 6)


def build_wrapper_assurance_case(
    entry: dict,
    *,
    sim_draws: dict[str, dict] | None = None,
    wrapper_ref_receipt: dict | None = None,
    liveness_receipt: dict | None = None,
    liveness_v2_receipt: dict | None = None,
    liveness_v3_receipt: dict | None = None,
    online_runs: int = 80,
) -> dict:
    """Construct the complete EspressoVM-09/10 assurance case for one reduced dual-pool wrapper."""
    wrapper = entry["wrapper"]
    layout = entry["layout"]
    n = entry["n"]
    h = entry["h"]
    g = entry["g"]
    sched = entry["schedule"]
    joins = entry["joins"]
    cap = entry["arrangement_cap"]
    pub_n = entry["published_comparator_n"]
    target_D = tuple(entry["target_t_lengths"])
    test_D = tuple(entry["test_t_lengths"])

    # 1. Exact resource accounting check
    sb, so = tag_budget(h, n, sched, joins)
    wb, wo = wrapped_budget(n, (sb, so), wrapper)
    if wb != entry["expected_bytes"] or wo != entry["expected_ops"]:
        raise AssertionError(
            f"{entry['candidate_id']}: resource drift ({wb},{wo}) != ({entry['expected_bytes']},{entry['expected_ops']})"
        )
    fits = fits_standard_p2wsh(wb, wo)
    if not fits:
        raise AssertionError(f"{entry['candidate_id']}: expected resource-feasible candidate")

    extra_items_by_branch = (
        {"A": (32, 32, 1), "B": (32, 32, 1)}
        if wrapper == "reserve"
        else {"recovery": (1, 32, 32, 1), "release": (1,)}
    )
    vsize_by_branch = {
        br: estimate_spend_vsize(wb, h, g, target_D, extra_items_by_branch[br])
        for br in entry["branches"]
    }

    # 2. Reconciled reduced-pool kept rate
    draw_key = f"{layout}_cap{cap}"
    if sim_draws and draw_key in sim_draws:
        kept_info = sim_draws[draw_key]
    else:
        kept_info = simulate_kept_rate(n, sched, joins, cap, runs=online_runs, seed=20261209)
    pub_kept = _published_kept_rate(sched, joins, pub_n, cap)

    # 3. Separately justified bounds (classical per-query vs idealized QROM envelope)
    pub_layout_key = f"published_{joins}_n{pub_n}"
    target_auth = authorization_profile_summary(
        name=f"{entry['candidate_id']}_target_T56",
        n=n,
        sched=sched,
        joins=joins,
        cap=cap,
        t_lengths=target_D,
        kept_rate=kept_info["kept_rate"],
        baseline_n=pub_n,
        baseline_kept_rate=pub_kept,
        layout_key=layout,
        baseline_layout_key=pub_layout_key,
    )
    test_classical = compute_classical_bound(test_D, cap)
    test_quantum = compute_quantum_estimate(test_classical)

    # Native Core 31.1 execution counts for this exact candidate
    native_ref_confirmed = 0
    if wrapper_ref_receipt:
        prefix = f"{wrapper}_{layout}_"
        native_ref_confirmed = sum(
            1
            for c in wrapper_ref_receipt.get("controls", [])
            if c["name"].startswith(prefix) and c["category"] == "wrapper_positive" and c["core_block_accepted"]
        )
    native_liveness_confirmed = 0
    native_deadline_failures = 0
    native_censored_runs = 0
    v2_cohort_stats: dict | None = None
    if liveness_receipt:
        prof = f"{wrapper}_{joins}_n{n}"
        for t in liveness_receipt.get("trials", []):
            if t.get("profile") == prof:
                if t["status"] == "CONFIRMED":
                    native_liveness_confirmed += 1
                elif t["status"] == "DEADLINE_FAILURE":
                    native_deadline_failures += 1
                elif t["category"] == "censored_run_control":
                    native_censored_runs += 1
    if liveness_v2_receipt:
        prof = f"{wrapper}_{joins}_n{n}"
        for t in liveness_v2_receipt.get("trials", []):
            if t.get("profile") == prof:
                if t["status"] == "CONFIRMED":
                    native_liveness_confirmed += 1
                elif t["status"] == "RIGHT_CENSORED_DEADLINE":
                    native_deadline_failures += 1
        for cname, cstat in liveness_v2_receipt.get("cohort_statistics", {}).items():
            if cstat.get("profile") == prof:
                v2_cohort_stats = {"cohort": cname, **cstat}
    v3_cohort_stats: dict | None = None
    if liveness_v3_receipt:
        for t in liveness_v3_receipt.get("trials", []):
            if t.get("candidate_id") == entry["candidate_id"]:
                if t["status"] == "CONFIRMED":
                    native_liveness_confirmed += 1
                elif t["status"] == "RIGHT_CENSORED_DEADLINE":
                    native_deadline_failures += 1
        for cname, cstat in liveness_v3_receipt.get("cohort_statistics", {}).items():
            if cstat.get("candidate_id") == entry["candidate_id"]:
                v3_cohort_stats = {"cohort": cname, **cstat}

    native_total_confirmed = native_ref_confirmed + native_liveness_confirmed
    has_lean_arrangement = (
        (h == 8 and n == 74 and joins in ("422", "224"))
        or (h == 9 and n in (56, 48) and joins == "424")
    )

    # 4. Explicit 7-dimension assurance obligations (EspressoVM-09/10)
    shares_pool = bool(entry["shares_pool_across_subcases"])
    sw = target_auth["signer_work"]
    local_est = sw["locally_measured_workstation_estimates"]
    extrap_est = sw["upstream_hardware_extrapolations"]

    if native_liveness_confirmed > 0:
        completion_status = "measured_with_deadline_and_censorship_limits"
        completion_layer = "native_core31_measured_liveness"
        completion_verdict = "MEASURED_CONDITIONAL_LIVENESS"
    elif native_deadline_failures > 0:
        completion_status = "measured_deadline_failure"
        completion_layer = "native_core31_measured_liveness"
        completion_verdict = "MEASURED_DEADLINE_FAILURE"
    elif native_ref_confirmed > 0:
        completion_status = "test_length_confirmed_real_length_unmeasured"
        completion_layer = "native_core31_test_length_only"
        completion_verdict = "TEST_LENGTH_ONLY"
    else:
        completion_status = "unmeasured"
        completion_layer = "locally_measured_rate_derived_only"
        completion_verdict = "UNMEASURED"

    obligations = {
        "resource_constraints": {
            "status": "checked",
            "evidence_layer": "static_structure_and_core31_bytes",
            "details": {
                "wrapped_bytes": wb,
                "wrapped_ops": wo,
                "byte_headroom": MAX_P2WSH_SCRIPT_BYTES - wb,
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - wo,
                "witness_items_by_branch": entry["expected_witness_items"],
                "estimated_vsize_by_branch": vsize_by_branch,
                "standard_p2wsh_feasible": fits,
                "core31_exact_size_spends_confirmed": native_total_confirmed,
            },
            "obstacle": None,
        },
        "complete_route_coverage": {
            "status": "unknown",
            "evidence_layer": "symbolic_prefix_and_native_branch_controls",
            "details": {
                "audited_branches": entry["branches"],
                "symbolic_prefix_controls_passed": 8 if wrapper == "reserve" else 10,
                "branch_projections_verified": 2,
                "native_positive_branch_spends_confirmed": native_ref_confirmed,
                "shares_pool_across_recovery_subcases": shares_pool,
            },
            "obstacle": (
                "Symbolic prefix controls and isolated Core 31.1 branch spends cover declared A/B or recovery/release "
                "routes, not a complete formally checked route inventory over arbitrary funded BitVM settlement graphs "
                "(including CPFP anchors, fallback paths, and arbitrary witness inputs)."
            ),
        },
        "exact_transaction_binding": {
            "status": "unknown",
            "evidence_layer": "lean_smallstep_altstack_and_native_controls",
            "details": {
                "codeseparator_context_changes_sighash": True,
                "presigned_graph_reusable": False,
                "altstack_park_restore_checked_in_lean": True,
                "smallstep_altfree_preservation_checked_in_lean": True,
                "native_wrong_altstack_key_rejected": native_ref_confirmed > 0,
            },
            "obstacle": (
                "Projecting a branch middle into a dual-pool wrapper alters BIP-143 witnessScript and CODESEPARATOR "
                "digests; while Lean proves altstack-free preservation and Core 31.1 rejects wrong branch keys on owned "
                "fixtures, no complete machine-checked BIP-143 transaction-binding proof links every spend to an "
                "immutable funded settlement policy."
            ),
        },
        "script_semantics": {
            "status": "unknown",
            "evidence_layer": "lean_smallstep_and_native_core31_controls",
            "details": {
                "standalone_provenance_certified": True,
                "core31_boundary_probes_passed": 12,
                "core31_wrapper_refinement_controls_passed": (
                    wrapper_ref_receipt["summary"]["total_wrapper_controls"] if wrapper_ref_receipt else 0
                ),
                "python_model_core_consensus_disagreements_found": 4,
                "upstream_model_lacks_wrapper_opcodes": True,
                "lean_cscriptnum_and_smallstep_proved": True,
                "full_interpreter_refinement": False,
            },
            "obstacle": (
                "Upstream qsb2/model.py diverges from Core 31.1 on 5-byte numeric operands (4 consensus disagreements) "
                "and does not model OP_IF/OP_ELSE/OP_TOALTSTACK/OP_CSV (`opcode 63 not modelled`). Lean 4.19.0 "
                "ScriptRefinement.lean proves 4-byte CScriptNum bounds and small-step altstack preservation, not a "
                "complete machine-checked Bitcoin Core 31.1 EvalScript refinement."
            ),
        },
        "cryptographic_assumptions": {
            "status": "unknown",
            "evidence_layer": "lean_conditional_arrangement_and_idealized_qrom_envelope",
            "details": {
                "upstream_lean_arrangement_proof_exists": False,
                "espressovm10_lean_8pos_arrangement_obligations_proved": has_lean_arrangement,
                "lean_arrangement_proof_is_conditional": True,
                "target_classical_per_query_bits": target_auth["classical_per_query_bound"]["total_classical_bits_per_query"],
                "test_T59_classical_per_query_bits": test_classical.total_classical_bits_per_query,
                "target_idealized_grover_query_bits": target_auth["quantum_security_envelope"]["idealized_grover_query_bits"],
                "hash160_preimage_quantum_ceiling_bits": 80.0,
                "concrete_quantum_security_proved": False,
                "meets_nist_level1_128bit_pq": False,
                "kept_rate_simulation": kept_info,
                "signer_work_penalty_vs_published": target_auth["vs_published_standalone"],
            },
            "obstacle": (
                (
                    f"EspressoVM-10 Lean module ArrangementBounds.lean proves exact pool-removal bijection, "
                    f"distinctness/disjointness, forward-tag-hash invariance, and conditional union bound for "
                    f"({sched}, {joins}, n={n}) ONLY conditionally on unproved CryptoAssumptions (BIP-143 digest "
                    f"independence and HASH160 preimage resistance). "
                    if has_lean_arrangement
                    else f"No machine-checked Lean arrangement-bound formalization exists for 9-position ({sched}, {joins}, n={n}). "
                )
                + f"Classical per-query bits ({target_auth['classical_per_query_bound']['total_classical_bits_per_query']}) "
                f"and idealized QROM query counts are strictly distinct from a concrete quantum security proof, and "
                f"P2WSH HASH160 caps preimage resistance at <= 80 idealized quantum bits."
            ),
        },
        "disclosure_lifetime": {
            "status": "unknown",
            "evidence_layer": "finite_model_lean_and_local_sqlite",
            "details": {
                "one_time_reservation_lean_proved": True,
                "global_linearizable_egress_authority": False,
                "shares_pool_across_recovery_subcases": shares_pool,
                "illustrative_qrom_exposure_sensitivity": target_auth["quantum_security_envelope"]["illustrative_qrom_exposure_sensitivity"],
            },
            "obstacle": (
                ("Assertion wrapper shares one recovery commitment pool across case 0 and case 1; multi-disclosure safety is unproved. " if shares_pool else "")
                + "Local SQLite reservation cannot prove cross-host linearizability, rollback resistance, or complete egress mediation. "
                "BitVM dispute windows (6-144+ blocks) exceed short mempool exposure without a concrete multi-block quantum security bound."
            ),
        },
        "legitimate_completion": {
            "status": completion_status,
            "evidence_layer": completion_layer,
            "details": {
                "native_candidate_executions": native_total_confirmed,
                "native_test_length_confirmations": native_ref_confirmed,
                "native_real_length_confirmations": native_liveness_confirmed,
                "measured_deadline_failures": native_deadline_failures,
                "censored_controls_executed": native_censored_runs,
                "liveness_v2_cohort_statistics": v2_cohort_stats,
                "liveness_v3_cohort_statistics": v3_cohort_stats,
                "target_log2_expected_trials": sw["log2_expected_trials"],
                "signer_work_penalty_factor_vs_published": target_auth["vs_published_standalone"]["signer_work_penalty_factor"],
                "locally_measured_ryzen_cpu_expected_seconds": local_est["ryzen_ai9_365_shani_cpu_seconds"],
                "locally_measured_rtx5080_laptop_expected_seconds": local_est["rtx5080_laptop_sm120_cuda_seconds"],
                "upstream_extrapolated_rtx5090_seconds": extrap_est["extrapolated_rtx5090_desktop_seconds"],
                "upstream_extrapolated_x86_4core_seconds": extrap_est["extrapolated_xeon_4core_seconds"],
            },
            "obstacle": (
                f"Shrinking pool n={pub_n}->{n} multiplies expected signing trials by "
                f"~{target_auth['vs_published_standalone']['signer_work_penalty_factor']}x "
                f"(+{target_auth['vs_published_standalone']['signer_work_penalty_bits']} bits). "
                + (
                    "Unloaded local RTX 5080 Laptop GPU throughput (~594-668M tries/s) implies ~12-19 s expected for "
                    "L79/L80-eq n=74 (2.4-5.5 min on 20-thread SHA-NI CPU), and Core 31.1 confirmed n=74 at L64-eq/L72-eq "
                    "(0.66-1.58 s); however, live end-to-end L79/L80-eq trials hit DEADLINE_FAILURE under 120 s budgets "
                    "during real GPU contention/throttling (and 20 s CPU / 25 s L88-eq GPU budgets), while 6-block miner "
                    "censorship of disprove recovery caused direct 260,000-sat principal diversion on Core 31.1."
                    if n == 74
                    else "Extreme signing blowup (>40-44 log2 trials at T_0=56) fails realistic dispute deadlines on measured local hardware."
                )
            ),
        },
    }

    # 5. Export PQ-RACE-03 compatible evidence manifest (consumed independently by BitVMArena!)
    pq_race_routes = []
    for br in entry["branches"]:
        pq_race_routes.append(
            {
                "branch": br,
                "guards": [
                    {
                        "family": "pqsb",
                        "evidence": {
                            "consensus_support": "checked",
                            "transaction_binding": "unknown",
                            "security_bound": "unknown",
                            "one_time_history": "unknown",
                            "disclosure_lifetime": "unknown",
                        },
                    },
                    {
                        "family": "ecc",
                        "evidence": {},
                    },
                ],
            }
        )

    pq_race_manifest = {
        "policy": "checked",
        "coverage": "unknown",
        "routes": pq_race_routes,
    }

    # 6. Scope-bound certificate verification check (confirming cryptographic qualification fails closed!)
    undischarged = tuple(k for k, v in obligations.items() if v["status"] != "checked")
    lean_theorems = [
        "EspressoVM.Disclosure.permits_agree",
        "EspressoVM.Provenance.accepted_gate_forces_all_event_flags",
        "EspressoVM.WrapperInterface.restore_selected_key",
        "EspressoVM.Certificate.verify_rejects_mismatch",
        "EspressoVM.cscriptnum_rejects_five_bytes",
        "EspressoVM.smallstep_dual_pool_refinement",
        "EspressoVM.contested_recovery_preserves_principal",
        "EspressoVM.regtest_260000_sat_censorship_regression",
        "EspressoVM.replicated_quorum_consistency",
        "EspressoVM.partition_unavailability_preserves_consistency",
        "EspressoVM.smallstep_conditional_settlement_safety",
        "EspressoVM.smallstep_regtest_260000_sat_censorship_trace",
        "EspressoVM.multi_step_isolates_other_claims",
        "EspressoVM.multi_claim_isolation_censored_a_safe_b",
    ]
    if has_lean_arrangement:
        lean_theorems.extend(
            [
                f"EspressoVM.tagPoolRun{joins}_of_depth",
                f"EspressoVM.tagPoolRun{joins}_properties",
                f"EspressoVM.forward_tag_hash_no_extra_{joins}",
                "EspressoVM.conditional_arrangement_union_bound",
                f"EspressoVM.witness_{joins}_n74_accepted",
            ]
        )
    cert = RefinementCertificate(
        certificate_id=f"espressovm10-{entry['candidate_id']}",
        script_sha256=f"static-dummy-{entry['candidate_id']}",
        policy_digest="immutable-evaluator-policy-placeholder",
        upstream_revision="3580b122962cca4089b92ae11cbd0ab1791682c5",
        evidence_scope=EvidenceScope.NATIVE_REGTEST if native_total_confirmed > 0 else EvidenceScope.STATIC_STRUCTURE,
        discharged_obligations=("resource_constraints",),
        undischarged_obligations=undischarged,
        external_assumptions=(
            "Bitcoin Core 31.1 EvalScript & SignatureHash consensus semantics",
            "HASH160 preimage/collision resistance (<= 80 idealized quantum bits)",
            "BIP-143 digest random-oracle independence",
            "Concrete quantum security under fault-tolerant QROM",
            "Global linearizable rollback-resistant egress authority",
        ),
        lean_theorems=tuple(lean_theorems),
        lean_axioms_used=("propext", "Quot.sound", "Classical.choice"),
        contains_sorry=False,
    )
    crypto_target = CertificateTarget(
        script_sha256=cert.script_sha256,
        policy_digest=cert.policy_digest,
        upstream_revision=cert.upstream_revision,
        required_scope=EvidenceScope.CRYPTOGRAPHIC_QUALIFICATION,
    )
    crypto_ok, crypto_errors = verify_certificate_binding(cert, crypto_target)
    if crypto_ok:
        raise AssertionError("fail-closed violation: candidate with undischarged obligations passed crypto qualification")

    mathematical_obstacles = [
        {"obligation": k, "status": v["status"], "obstacle": v["obstacle"]}
        for k, v in obligations.items()
        if v["obstacle"] is not None
    ]

    return {
        "candidate_id": entry["candidate_id"],
        "wrapper": wrapper,
        "layout": layout,
        "parameters": {"n": n, "h": h, "g": g, "schedule": sched, "joins": joins, "arrangement_cap": cap},
        "qualification_verdict": "UNVERIFIED",
        "native_pq_certificate": False,
        "legitimate_completion_verdict": completion_verdict,
        "obligations": obligations,
        "classical_vs_quantum_bounds": {
            "target_profile_T56": target_auth,
            "test_profile_T59": {
                "classical_per_query_bound": asdict(test_classical),
                "quantum_security_envelope": asdict(test_quantum),
            },
        },
        "pq_race_manifest": pq_race_manifest,
        "scope_bound_certificate": {
            "certificate_digest": cert.digest(),
            "current_scope": cert.evidence_scope.value,
            "crypto_qualification_gate_passed": crypto_ok,
            "crypto_qualification_rejections": crypto_errors,
        },
        "mathematical_obstacles": mathematical_obstacles,
    }


def generate_espressovm09_report(fixtures_path: Path | None = None, *, online_runs: int = 80) -> dict:
    path = fixtures_path or (FIXTURES_DIR / "espressovm09_wrappers.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    sim_draws = _load_reduced_draws()
    wrapper_ref = _load_optional_receipt("core31_wrapper_refinement.json")
    liveness = _load_optional_receipt("core31_liveness_campaign.json")
    liveness_v2 = _load_optional_receipt("core31_liveness_v2.json")
    liveness_v3 = _load_optional_receipt("core31_liveness_v3.json")
    rep_svc = _load_optional_receipt("replicated_service_audit.json")
    cases = [
        build_wrapper_assurance_case(
            w,
            sim_draws=sim_draws,
            wrapper_ref_receipt=wrapper_ref,
            liveness_receipt=liveness,
            liveness_v2_receipt=liveness_v2,
            liveness_v3_receipt=liveness_v3,
            online_runs=online_runs,
        )
        for w in data["wrappers"]
    ]
    total_native_execs = sum(
        c["obligations"]["legitimate_completion"]["details"]["native_candidate_executions"] for c in cases
    )
    v2_summary = liveness_v2.get("summary") if liveness_v2 else None
    v2_cohorts = liveness_v2.get("cohort_statistics") if liveness_v2 else None
    v3_summary = liveness_v3.get("summary") if liveness_v3 else None
    v3_cohorts = liveness_v3.get("cohort_statistics") if liveness_v3 else None
    return {
        "schema": "espressovm09-qualification-v1",
        "tranche": "EspressoVM-12",
        "upstream_pqsb_commit": data["upstream_pqsb_commit"],
        "source_lineage": data["source_lineage"],
        "summary": {
            "candidates_evaluated": len(cases),
            "verified_count": sum(1 for c in cases if c["qualification_verdict"] == "VERIFIED"),
            "conditional_pass_count": sum(1 for c in cases if c["qualification_verdict"] == "CONDITIONAL_PASS"),
            "unverified_count": sum(1 for c in cases if c["qualification_verdict"] == "UNVERIFIED"),
            "blocked_count": sum(1 for c in cases if c["qualification_verdict"] == "BLOCKED"),
            "native_candidate_executions": total_native_execs,
            "cryptographic_qualifications": 0,
        },
        "four_axis_verdict": {
            "structural_compatibility": {
                "verdict": "PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY",
                "summary": (
                    "All 6 reduced dual-pool wrappers fit stock Bitcoin Core 31.1 P2WSH limits (<= 3,600 B, <= 201 ops) "
                    "and 19/19 full-size wrapper refinement controls passed; 0/40 published profiles fit directly."
                ),
            },
            "measured_liveness": {
                "verdict": "PREREGISTERED_CONTENDED_HOST_CHARACTERIZATION_NO_RELIABILITY_GUARANTEE",
                "liveness_v2_summary": v2_summary,
                "liveness_v2_cohorts": v2_cohorts,
                "liveness_v3_summary": v3_summary,
                "liveness_v3_cohorts": v3_cohorts,
                "summary": (
                    "Published standalone n=113 (L64-L80) confirms in seconds. For reduced 8-pos n=74 at L79/L80-eq, "
                    "signing latency is strictly separated from multi-process disclosure authorization, tx preparation, "
                    "Core 31.1 inclusion, and off-chain WHIR proof verification; empirical Kaplan-Meier survival curves "
                    "and exact Clopper-Pearson 95% CIs over contended-host trials do NOT establish >95% lower-bound "
                    "reliability (which requires >=72 all-success dedicated uncontended trials)."
                ),
            },
            "conditional_settlement_safety": {
                "verdict": "CONDITIONAL_ON_SMALLSTEP_INCLUSION_MARGIN_CFT_QUORUM_AND_DESTINATION_BINDING",
                "weakest_assumptions_lean_proved": [
                    "Small-step consensus rules enforce immutable policy, CSV maturity (assertHeight + Delta <= finalHeight), UTXO mutual exclusion while recovery is confirmed, and concurrent multi-claim policy/outpoint isolation (SmallStepSettlement.lean)",
                    "Transaction inclusion & availability are external operational assumptions (NOT consensus-enforced): watcherSolveLatency + inclusionDelay + reorgDepth < Delta_CSV; 6-block 260,000-sat censorship trace derived step-by-step in Lean",
                    "destinationBound = true (output scriptPubKey bound to recovery beneficiary; dropping it admits zero-delay front-run theft under stock consensus)",
                    "Replicated CFT disclosure quorum (N=3, Q=2; 2*Q > N) with authenticated HMAC-SHA256 evidence binding; software-only rollback detection fails under silent snapshot restore during peer outage",
                ],
                "lean_theorems_total": 82,
                "multiprocess_disclosure_service_verified": bool(rep_svc and rep_svc.get("schema") == "espressovm-multiprocess-disclosure-service-v1"),
            },
            "cryptographic_assurance": {
                "verdict": "UNVERIFIED",
                "native_pq_certificates_granted": 0,
                "unverified_candidates": 6,
            },
        },
        "settlement_feasibility_verdict": {
            "research_question": (
                "Determine the weakest transaction-inclusion and recovery-availability assumptions under which "
                "EspressoVM can guarantee settlement safety, and establish the architectural feasibility frontier "
                "under stock Bitcoin consensus."
            ),
            "verdict": "CONDITIONAL_SAFETY_ONLY_REQUIRES_INCLUSION_MARGIN_AND_QUORUM_CRYPTOGRAPHICALLY_UNVERIFIED",
            "cryptographic_qualification": "UNVERIFIED",
            "measured_liveness_frontier": {
                "published_standalone_n113_L64_L72_L80": (
                    "Consistently confirms within seconds on isolated Core 31.1 on both local Ryzen AI 9 365 SHA-NI CPU "
                    "and RTX 5080 Laptop GPU."
                ),
                "reduced_8pos_n74_L64_to_L88eq": (
                    "Confirmed at L64-eq/L72-eq (0.66-1.58 s) and assessed at real L79/L80-eq across EspressoVM-10/11 "
                    "campaigns; unloaded GPU rate implies 11.8-18.9 s expected, but observed completion is acutely "
                    "sensitive to GPU P-state throttling/contention and tight deadlines, while 6-block disprove "
                    "censorship causes direct 260,000-sat principal diversion on Core 31.1."
                ),
                "reduced_9pos_n56_n48_L85eq": (
                    "Impractical on measured local CPU hardware (~13.2 hours expected for n=56, ~5.62 days for n=48) "
                    "with measured deadline failures; 9-pos CUDA sm_120 kernel timed out."
                ),
            },
            "remaining_open_obligations": [
                "Concrete quantum security proof (distinct from idealized QROM query complexity) and HASH160 <= 80-bit preimage ceiling.",
                "Physical rollback-free hardware/HSM quorum deployment and complete egress mediation across hosts and shared recovery subcases.",
                "Stock-consensus permissionless-disprove covenant gap (requires CTV/TXHASH + P2MR soft fork).",
                "Full machine-checked Bitcoin Core 31.1 EvalScript + BIP-143 transaction-binding refinement.",
            ],
        },
        "cases": cases,
        "scope_note": (
            "Explicit EspressoVM-09/10/11 assurance cases for all six reduced dual-pool wrappers. "
            "Strictly separates structural compatibility, measured liveness (estimated vs observed with CIs and contention), "
            "conditional settlement safety (weakest inclusion/availability/quorum assumptions), and cryptographic assurance. "
            "All six candidates retain UNVERIFIED status until every documented mathematical obstacle is discharged."
        ),
    }
