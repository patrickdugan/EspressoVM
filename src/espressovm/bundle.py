"""Pinned evidence bundle generator and self-consistency checker.

Produces `receipts/evidence_bundle.json`, which is consumed independently by
BitVMArena's EspressoVM research track. Self-reported passing checks in this
bundle NEVER constitute an independent security certificate.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import subprocess

from . import LEAN_DIR, MANIFESTS_DIR, RECEIPTS_DIR, REPO_ROOT
from .accounting import full_accounting_report
from .disclosure import run_finite_disclosure_model, run_replicated_disclosure_audit
from .policy import synthetic_holding_policy_matrix
from .proof_system import build_bitvm3_whir_resource_study
from .qualification import generate_espressovm09_report
from .semantics import audit_numeric_encodings


def _git_head(repo: Path) -> str:
    try:
        return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_optional_json(path: Path) -> dict | None:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def build_evidence_bundle(*, producer_commit: str | None = None) -> dict:
    deps = json.loads((MANIFESTS_DIR / "dependencies.json").read_text(encoding="utf-8"))
    inv = json.loads((MANIFESTS_DIR / "imported_inventory.json").read_text(encoding="utf-8"))

    accounting = full_accounting_report()
    policy_matrix = synthetic_holding_policy_matrix()
    disclosure_model = run_finite_disclosure_model()
    replicated_disclosure = run_replicated_disclosure_audit()
    numeric_audit = audit_numeric_encodings()
    qual = generate_espressovm09_report()
    bitvm3_whir = build_bitvm3_whir_resource_study()

    lean_receipt = _load_optional_json(RECEIPTS_DIR / "lean_audit_receipt.json")
    sim_audit_receipt = _load_optional_json(RECEIPTS_DIR / "simulation_audit_receipt.json")
    rep_service_receipt = _load_optional_json(RECEIPTS_DIR / "replicated_service_audit.json")
    bft_disclosure_receipt = _load_optional_json(RECEIPTS_DIR / "bft_disclosure_audit.json")
    pq_bft_disclosure_receipt = _load_optional_json(RECEIPTS_DIR / "pq_bft_disclosure_audit.json")
    rust_mldsa_bft_receipt = _load_optional_json(RECEIPTS_DIR / "rust_mldsa_bft_benchmark.json")
    batch_dlc_receipt = _load_optional_json(RECEIPTS_DIR / "batch_dlc_settlement.json")
    settlement_sim_receipt = _load_optional_json(RECEIPTS_DIR / "end_to_end_settlement_sim.json")
    core_boundary_receipt = _load_optional_json(RECEIPTS_DIR / "core31_boundary_receipt.json")
    core_bitvm3_receipt = _load_optional_json(RECEIPTS_DIR / "core31_bitvm3_integration.json")
    core_wrapper_ref_receipt = _load_optional_json(RECEIPTS_DIR / "core31_wrapper_refinement.json")
    core_liveness_receipt = _load_optional_json(RECEIPTS_DIR / "core31_liveness_campaign.json")
    core_liveness_v2_receipt = _load_optional_json(RECEIPTS_DIR / "core31_liveness_v2.json")
    liveness_v3_prereg = _load_optional_json(RECEIPTS_DIR / "liveness_v3_preregistration.json")
    core_liveness_v3_receipt = _load_optional_json(RECEIPTS_DIR / "core31_liveness_v3.json")
    liveness_v4_prereg = _load_optional_json(RECEIPTS_DIR / "liveness_v4_preregistration.json")
    core_liveness_v4_receipt = _load_optional_json(RECEIPTS_DIR / "core31_liveness_v4.json")
    liveness_v5_prereg = _load_optional_json(RECEIPTS_DIR / "liveness_v5_preregistration.json")
    core_liveness_v5_receipt = _load_optional_json(RECEIPTS_DIR / "core31_liveness_v5_80w_gpu.json")
    v14_gpu_gate_receipt = _load_optional_json(RECEIPTS_DIR / "v14_gpu_hardware_gate.json")
    v15_gpu_gate_receipt = _load_optional_json(RECEIPTS_DIR / "v15_gpu_hardware_gate.json")
    v16_gpu_thermal_gate_receipt = _load_optional_json(RECEIPTS_DIR / "v16_gpu_thermal_gate.json")
    thermal_reliability_receipt = _load_optional_json(RECEIPTS_DIR / "thermal_reliability_audit.json")
    native_pq_comparator_receipt = _load_optional_json(RECEIPTS_DIR / "native_pq_comparator_regtest.json")
    experimental_pq_consensus_receipt = _load_optional_json(RECEIPTS_DIR / "experimental_pq_consensus_audit.json")
    replay_baseline_receipt = _load_optional_json(RECEIPTS_DIR / "replay_baseline_receipt.json")

    lean_files = sorted(LEAN_DIR.rglob("*.lean"))
    lean_digests = {str(p.relative_to(REPO_ROOT)).replace("\\", "/"): _sha256_file(p) for p in lean_files}

    bundle_body = {
        "schema": "espressovm-evidence-bundle-v1",
        "tranche": "EspressoVM-16",
        "producer_repository": "https://github.com/patrickdugan/EspressoVM",
        "producer_commit": producer_commit or _git_head(REPO_ROOT),
        "upstream_pqsb_commit": deps["upstream_pqsb"]["commit"],
        "pinned_whir_commit": deps["pinned_whir_verifier"]["commit"],
        "historical_lineage_commit": inv["source_commit"],
        "self_report_warning": (
            "Produced by the EspressoVM implementation repository. Passing implementation tests "
            "do NOT grant a security certificate; independent qualification verdicts must be computed externally."
        ),
        "evidence_layers": {
            "static_accounting": {
                "published_profiles_checked": accounting["published_profiles_checked"],
                "published_wrapper_substitutions_checked": accounting["published_wrapper_substitutions_checked"],
                "published_wrapper_substitutions_fit": accounting["published_wrapper_substitutions_fit"],
                "frontier_examined": accounting["frontier_examined"],
                "frontier_feasible_total": accounting["frontier_feasible_total"],
                "frontier_feasible_grouped_tag": accounting["frontier_feasible_grouped_tag"],
                "reduced_six_wrappers": accounting["reduced_six_wrappers"],
                "soft_fork_comparator": accounting["soft_fork_comparator"],
            },
            "finite_models": {
                "holding_policy_matrix": policy_matrix,
                "disclosure_transition_model": disclosure_model,
                "replicated_disclosure_audit": replicated_disclosure,
                "replicated_service_audit": rep_service_receipt,
                "bft_disclosure_audit": bft_disclosure_receipt,
                "pq_bft_disclosure_audit": pq_bft_disclosure_receipt,
                "rust_mldsa_bft_benchmark": rust_mldsa_bft_receipt,
                "batch_dlc_settlement": batch_dlc_receipt,
                "end_to_end_settlement_sim": settlement_sim_receipt,
                "numeric_encoding_audit": numeric_audit,
                "imported_history_file_count": inv["file_count"],
                "baseline_replay_receipt": replay_baseline_receipt,
                "simulation_and_solver_audit": sim_audit_receipt,
            },
            "lean_formal_verification": {
                "toolchain": deps["lean"]["toolchain"],
                "lean_file_digests": lean_digests,
                "audit_receipt": lean_receipt,
            },
            "native_core_observations": {
                "core31_boundary_controls": core_boundary_receipt,
                "bitvm3_whir_regtest_controls": core_bitvm3_receipt,
                "core31_wrapper_refinement": core_wrapper_ref_receipt,
                "core31_liveness_campaign": core_liveness_receipt,
                "core31_liveness_v2": core_liveness_v2_receipt,
                "liveness_v3_preregistration": liveness_v3_prereg,
                "core31_liveness_v3": core_liveness_v3_receipt,
                "liveness_v4_preregistration": liveness_v4_prereg,
                "core31_liveness_v4": core_liveness_v4_receipt,
                "liveness_v5_preregistration": liveness_v5_prereg,
                "core31_liveness_v5_80w_gpu": core_liveness_v5_receipt,
                "v14_gpu_hardware_gate": v14_gpu_gate_receipt,
                "v15_gpu_hardware_gate": v15_gpu_gate_receipt,
                "v16_gpu_thermal_gate": v16_gpu_thermal_gate_receipt,
                "thermal_reliability_audit": thermal_reliability_receipt,
                "native_pq_comparator_regtest": native_pq_comparator_receipt,
                "experimental_pq_consensus_audit": experimental_pq_consensus_receipt,
                "historical_hosted_l72_l80_note": (
                    "Historical jurassic-bitcoin EspressoVM-02 run 48272321229 (artifact IDs 16268006929, 16268280808); "
                    "distinguished from EspressoVM-10 newly reproduced local Core 31.1 standalone L64/L72/L80 and "
                    "reduced dual-pool wrapper runs."
                ),
            },
            "cryptographic_qualification_cases": qual,
            "bitvm3_whir_study": bitvm3_whir,
        },
        "manifest_digests": {
            "manifests/dependencies.json": _sha256_file(MANIFESTS_DIR / "dependencies.json"),
            "manifests/imported_inventory.json": _sha256_file(MANIFESTS_DIR / "imported_inventory.json"),
        },
    }

    canonical = json.dumps(bundle_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    bundle_body["bundle_content_sha256"] = hashlib.sha256(canonical).hexdigest()
    return bundle_body


def verify_evidence_bundle(bundle: dict) -> tuple[bool, list[str]]:
    """Verify internal digest integrity and required layer separation of a bundle."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return False, ["bundle_not_a_dict"]
    if bundle.get("schema") != "espressovm-evidence-bundle-v1":
        errors.append("unexpected_bundle_schema")
    recorded = bundle.get("bundle_content_sha256")
    if not isinstance(recorded, str) or len(recorded) != 64:
        errors.append("missing_or_invalid_bundle_sha256")
    else:
        copy = {k: v for k, v in bundle.items() if k != "bundle_content_sha256"}
        recomputed = hashlib.sha256(
            json.dumps(copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(recomputed, recorded):
            errors.append("bundle_content_sha256_mismatch")

    layers = bundle.get("evidence_layers", {})
    if not isinstance(layers, dict):
        errors.append("evidence_layers_not_a_dict")
        layers = {}
    required_layers = (
        "static_accounting",
        "finite_models",
        "lean_formal_verification",
        "native_core_observations",
        "cryptographic_qualification_cases",
        "bitvm3_whir_study",
    )
    for layer in required_layers:
        if layer not in layers:
            errors.append(f"missing_layer:{layer}")

    qual = layers.get("cryptographic_qualification_cases", {})
    if qual.get("summary", {}).get("cryptographic_qualifications", 1) != 0:
        errors.append("unexpected_self_claimed_cryptographic_qualification")

    return (len(errors) == 0), errors
