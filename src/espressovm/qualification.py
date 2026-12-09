"""Phase 2 (EspressoVM-09): Explicit assurance cases for the 6 reduced dual-pool wrappers.

Tracks every qualification obligation separately:
  1. complete_route_coverage
  2. exact_transaction_binding
  3. script_semantics_refinement
  4. cryptographic_assumptions_and_layout_bound
  5. disclosure_lifetime_and_history
  6. legitimate_completion
  7. resource_constraints

Exports PQ-RACE-compatible evidence manifests so BitVMArena (`research/pq_race_03/admission.py`
and the independent EspressoVM track) can evaluate every candidate independently.

Every modified wrapper candidate strictly retains `UNVERIFIED` status wherever a proof
obligation cannot be discharged, with explicit mathematical obstacles recorded.
"""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path

from . import FIXTURES_DIR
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

# Pinned high-precision reduced-pool kept-rate simulations (updated from 10k-20k draw benchmark)
# Method: deterministic seeded SplitMix64 sampling of solve_tags + arrangements (verified vs Python pure implementation).
# Marked explicitly as simulated, NOT proved.
DEFAULT_REDUCED_SIM_FILE = FIXTURES_DIR / "reduced_pool_draws.json"


def _load_reduced_draws() -> dict[str, dict]:
    if DEFAULT_REDUCED_SIM_FILE.is_file():
        return json.loads(DEFAULT_REDUCED_SIM_FILE.read_text(encoding="utf-8"))["draws"]
    return {}


def _published_kept_rate(schedule: str, joins: str, published_n: int, cap: int) -> float:
    hist = UPSTREAM_PUBLISHED_DRAWS[(schedule, joins, published_n)]
    return round(sum(hist[1 : cap + 1]) / sum(hist), 6)


def build_wrapper_assurance_case(
    entry: dict,
    *,
    sim_draws: dict[str, dict] | None = None,
    online_runs: int = 80,
) -> dict:
    """Construct the complete EspressoVM-09 assurance case for one reduced dual-pool wrapper."""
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

    # 2. Reduced-pool kept rate (prefer pinned high-precision 10k-20k draw fixture; fallback to fast Python sim)
    draw_key = f"{layout}_cap{cap}"
    if sim_draws and draw_key in sim_draws:
        kept_info = sim_draws[draw_key]
    else:
        kept_info = simulate_kept_rate(n, sched, joins, cap, runs=online_runs, seed=20261209)
    pub_kept = _published_kept_rate(sched, joins, pub_n, cap)

    # 3. Separately justified security bounds:
    #    - Target profile (e.g. L80/L79/L85-like first-position T=56)
    #    - Test-length control (all T=59, matching EspressoVM-07/08 static certificates)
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
    )
    test_classical = compute_classical_bound(test_D, cap)
    test_quantum = compute_quantum_estimate(test_classical)

    # 4. Explicit 7-dimension assurance obligations (EspressoVM-09)
    shares_pool = bool(entry["shares_pool_across_subcases"])
    obligations = {
        "resource_constraints": {
            "status": "checked",
            "evidence_layer": "static_structure",
            "details": {
                "wrapped_bytes": wb,
                "wrapped_ops": wo,
                "byte_headroom": MAX_P2WSH_SCRIPT_BYTES - wb,
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - wo,
                "witness_items_by_branch": entry["expected_witness_items"],
                "estimated_vsize_by_branch": vsize_by_branch,
                "standard_p2wsh_feasible": fits,
            },
            "obstacle": None,
        },
        "complete_route_coverage": {
            "status": "unknown",
            "evidence_layer": "symbolic_prefix_only",
            "details": {
                "audited_branches": entry["branches"],
                "symbolic_prefix_controls_passed": 8 if wrapper == "reserve" else 10,
                "branch_projections_verified": 2,
                "shares_pool_across_recovery_subcases": shares_pool,
            },
            "obstacle": (
                "Symbolic prefix controls cover declared A/B or recovery/release routes on inert role labels only; "
                "complete route inventory against an arbitrary funded BitVM settlement graph (including CPFP anchors, "
                "fallback paths, and arbitrary witness bytes) is not formally established."
            ),
        },
        "exact_transaction_binding": {
            "status": "unknown",
            "evidence_layer": "conditional_symbolic_and_lean_interface",
            "details": {
                "codeseparator_context_changes_sighash": True,
                "presigned_graph_reusable": False,
                "altstack_park_restore_checked_in_lean": True,
            },
            "obstacle": (
                "Projecting a branch middle into a dual-pool wrapper alters BIP-143 witnessScript and CODESEPARATOR "
                "digests; no full BIP-143 transaction-digest binding proof or native dual-pool Core execution exists "
                "linking the wrapper's ordinary + PQSB checks to an immutable funded settlement policy."
            ),
        },
        "script_semantics": {
            "status": "unknown",
            "evidence_layer": "partial_static_and_lean_lemmas",
            "details": {
                "standalone_provenance_certified": True,
                "core31_boundary_probes_passed": 12,
                "python_model_core_consensus_disagreements_found": 4,
                "full_interpreter_refinement": False,
            },
            "obstacle": (
                "Upstream qsb2/model.py diverges from Bitcoin Core 31.1 on 5-byte numeric operands (4 consensus "
                "disagreements measured). EspressoVM-07/08 Lean theorems prove provenance and park/restore under "
                "abstract stack semantics, not a complete machine-checked Core 31.1 EvalScript refinement."
            ),
        },
        "cryptographic_assumptions": {
            "status": "unknown",
            "evidence_layer": "computed_classical_and_analytical_quantum_envelope",
            "details": {
                "upstream_lean_arrangement_proof_exists": False,
                "target_classical_per_query_bits": target_auth["classical_per_query_bound"]["total_classical_bits_per_query"],
                "test_T59_classical_per_query_bits": test_classical.total_classical_bits_per_query,
                "target_idealized_grover_query_bits": target_auth["quantum_security_envelope"]["idealized_grover_query_bits"],
                "hash160_preimage_quantum_ceiling_bits": 80.0,
                "meets_nist_level1_128bit_pq": False,
                "kept_rate_simulation": kept_info,
                "signer_work_penalty_vs_published": target_auth["vs_published_standalone"],
            },
            "obstacle": (
                f"Upstream pqsb-lean/MultiPins113.lean proves relaxed_alpha_tagged ONLY for (AllBlCllllf, 422, n=113); "
                f"no machine-checked arrangement bound exists for ({sched}, {joins}, n={n}). "
                f"Moreover, classical per-query bits ({target_auth['classical_per_query_bound']['total_classical_bits_per_query']}) "
                f"do not establish a concrete quantum security proof under QROM/BIP-143 correlations, and HASH160 "
                f"caps preimage resistance at <= 80 quantum bits."
            ),
        },
        "disclosure_lifetime": {
            "status": "unknown",
            "evidence_layer": "finite_model_and_local_sqlite",
            "details": {
                "one_time_reservation_lean_proved": True,
                "global_linearizable_egress_authority": False,
                "shares_pool_across_recovery_subcases": shares_pool,
                "exposure_window_stress": target_auth["quantum_security_envelope"]["exposure_window_stress"],
            },
            "obstacle": (
                ("Assertion wrapper shares one recovery commitment pool across case 0 and case 1; multi-disclosure safety is unproved. " if shares_pool else "")
                + "Local SQLite reservation cannot prove cross-host linearizability, rollback resistance, or complete egress mediation. "
                "BitVM dispute windows (6-144+ blocks) exceed short mempool exposure without an adaptive multi-block QROM bound."
            ),
        },
        "legitimate_completion": {
            "status": "unmeasured",
            "evidence_layer": "extrapolated_signer_work_only",
            "details": {
                "native_candidate_executions": 0,
                "target_log2_expected_trials": target_auth["signer_work"]["log2_expected_trials"],
                "signer_work_penalty_factor_vs_published": target_auth["vs_published_standalone"]["signer_work_penalty_factor"],
                "extrapolated_rtx5090_seconds": target_auth["signer_work"]["extrapolated_rtx5090_seconds"],
                "extrapolated_x86_4core_seconds": target_auth["signer_work"]["extrapolated_x86_4core_seconds"],
                "censored_timeout_controls_executed": 0,
            },
            "obstacle": (
                "Zero native candidate executions have been run for this reduced dual-pool wrapper. "
                f"Shrinking pool n={pub_n}->{n} multiplies expected signing trials by "
                f"~{target_auth['vs_published_standalone']['signer_work_penalty_factor']}x "
                f"(+{target_auth['vs_published_standalone']['signer_work_penalty_bits']} bits), "
                "creating an unmeasured liveness and fee/deadline censorship risk."
            ),
        },
    }

    # 5. Export PQ-RACE-03 compatible evidence manifest (consumed independently by BitVMArena!)
    # Mapping strictly follows BitVMArena research/pq_race_03/admission.py fields for 'pqsb':
    #   consensus_support, transaction_binding, security_bound, one_time_history, disclosure_lifetime
    pq_race_routes = []
    for br in entry["branches"]:
        pq_race_routes.append(
            {
                "branch": br,
                "guards": [
                    {
                        "family": "pqsb",
                        "evidence": {
                            "consensus_support": "checked",  # fits <= 201 ops & <= 3600 B under stock Core 31.1 P2WSH
                            "transaction_binding": "unknown",  # full Script/BIP-143 refinement & native binding open
                            "security_bound": "unknown",  # no Lean bound for reduced n, no concrete quantum bound
                            "one_time_history": "unknown",  # no global rollback-resistant egress authority (+ shared recovery pool)
                            "disclosure_lifetime": "unknown",  # multi-block BitVM dispute window unproved under QROM
                        },
                    },
                    {
                        "family": "ecc",
                        "evidence": {},  # ordinary ECDSA co-signature fails under ECC-loss gate
                    },
                ],
            }
        )

    pq_race_manifest = {
        "policy": "checked",
        "coverage": "unknown",  # symbolic prefix only, not complete funded-graph inventory
        "routes": pq_race_routes,
    }

    # 6. Scope-bound certificate verification check (confirming cryptographic qualification fails closed!)
    undischarged = tuple(k for k, v in obligations.items() if v["status"] != "checked")
    cert = RefinementCertificate(
        certificate_id=f"espressovm09-{entry['candidate_id']}",
        script_sha256=f"static-dummy-{entry['candidate_id']}",
        policy_digest="immutable-evaluator-policy-placeholder",
        upstream_revision="3580b122962cca4089b92ae11cbd0ab1791682c5",
        evidence_scope=EvidenceScope.STATIC_STRUCTURE,
        discharged_obligations=("resource_constraints",),
        undischarged_obligations=undischarged,
        external_assumptions=(
            "Bitcoin Core 31.1 EvalScript & SignatureHash consensus semantics",
            "HASH160 preimage/collision resistance",
            "BIP-143 digest random-oracle independence",
            "Global linearizable rollback-resistant egress authority",
        ),
        lean_theorems=(
            "EspressoVM.Disclosure.permits_agree",
            "EspressoVM.Provenance.accepted_gate_forces_all_event_flags",
            "EspressoVM.WrapperInterface.restore_selected_key",
            "EspressoVM.Certificate.verify_rejects_mismatch",
        ),
        lean_axioms_used=("propext", "Quot.sound"),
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
        "legitimate_completion_verdict": "UNMEASURED",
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
    cases = [build_wrapper_assurance_case(w, sim_draws=sim_draws, online_runs=online_runs) for w in data["wrappers"]]
    return {
        "schema": "espressovm09-qualification-v1",
        "tranche": "EspressoVM-09",
        "upstream_pqsb_commit": data["upstream_pqsb_commit"],
        "source_lineage": data["source_lineage"],
        "summary": {
            "candidates_evaluated": len(cases),
            "verified_count": sum(1 for c in cases if c["qualification_verdict"] == "VERIFIED"),
            "conditional_pass_count": sum(1 for c in cases if c["qualification_verdict"] == "CONDITIONAL_PASS"),
            "unverified_count": sum(1 for c in cases if c["qualification_verdict"] == "UNVERIFIED"),
            "blocked_count": sum(1 for c in cases if c["qualification_verdict"] == "BLOCKED"),
            "native_candidate_executions": 0,
            "cryptographic_qualifications": 0,
        },
        "cases": cases,
        "scope_note": (
            "Explicit EspressoVM-09 assurance cases for all six reduced dual-pool wrappers. "
            "Classical per-query bounds and analytical quantum envelopes are reported strictly separately. "
            "All six candidates retain UNVERIFIED status until every documented mathematical obstacle is discharged."
        ),
    }
