"""Assurance CLI for EspressoVM."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

from . import LEAN_DIR, RECEIPTS_DIR
from .accounting import full_accounting_report
from .architectures import build_architecture_comparison
from .batch_dlc import build_batch_dlc_settlement_report
from .bft_disclosure import run_bft_disclosure_service_audit
from .bundle import build_evidence_bundle, verify_evidence_bundle
from .disclosure import run_finite_disclosure_model, run_replicated_disclosure_audit
from .experimental_pq_consensus import run_experimental_pq_consensus_audit
from .miner_direct_signet import (
    compute_miner_direct_liveness_model,
    evaluate_miner_direct_frontier,
    run_tl_espresso_signet_miner_direct_demo,
)
from .multisig_study import evaluate_multisig_compatibility_matrix, run_multisig_study_regtest
from .native_pq_comparator import run_native_pq_regtest_comparator
from .policy import synthetic_holding_policy_matrix
from .pq_bft_disclosure import run_pq_bft_disclosure_audit
from .proof_system import build_bitvm3_whir_resource_study
from .qualification import generate_espressovm09_report
from .tradelayer_vaults import build_signet_readonly_config, run_signet_readonly_preflight, run_tl_espresso_regtest_demo
from .regtest import (
    run_bitvm3_whir_settlement_regtest,
    run_core31_boundary_controls,
    run_core31_liveness_campaign,
    run_core31_liveness_v2_campaign,
    run_core31_liveness_v3_campaign,
    run_core31_liveness_v4_hardware_gate_campaign,
    run_core31_liveness_v5_80w_gpu_campaign,
    run_core31_wrapper_refinement,
)
from .replicated_service import run_multiprocess_disclosure_service_audit
from .semantics import audit_numeric_encodings
from .settlement_sim import run_end_to_end_settlement_simulation
from .thermal_scheduling import build_thermal_reliability_audit


def _emit(obj: dict, out_path: Path | None) -> None:
    text = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def verify_lean_framework() -> dict:
    """Build Lean 4.19.0 assurance framework, verify zero sorryAx and record axiom inventory."""
    lake = shutil.which("lake") or shutil.which("lake.exe")
    lean = shutil.which("lean") or shutil.which("lean.exe")
    if not lake or not lean:
        raise RuntimeError("lake/lean not found in PATH; install Lean 4.19.0 via elan")
    version = subprocess.check_output([lean, "--version"], cwd=str(LEAN_DIR), text=True).strip()
    if "4.19.0" not in version:
        raise RuntimeError(f"Expected Lean 4.19.0, got: {version}")
    build = subprocess.run([lake, "build"], cwd=str(LEAN_DIR), capture_output=True, text=True)
    if build.returncode != 0:
        raise RuntimeError(f"lake build failed:\n{build.stdout}\n{build.stderr}")

    # Run AxiomAudit.lean via `lake env lean` to capture all #print axioms outputs
    audit_file = LEAN_DIR / "EspressoVM" / "AxiomAudit.lean"
    audit = subprocess.run(
        [lake, "env", "lean", str(audit_file)],
        cwd=str(LEAN_DIR),
        capture_output=True,
        text=True,
    )
    combined = (audit.stdout + "\n" + audit.stderr).strip()
    if audit.returncode != 0:
        raise RuntimeError(f"AxiomAudit.lean failed:\n{combined}")
    if "sorryAx" in combined:
        raise RuntimeError(f"Forbidden sorryAx detected in Lean audit:\n{combined}")

    # Scan all Lean source files under lean/EspressoVM for raw `sorry` or `axiom ` declarations
    sorry_hits: list[str] = []
    custom_axioms: list[str] = []
    for lf in sorted((LEAN_DIR / "EspressoVM").glob("*.lean")):
        for lineno, line in enumerate(lf.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("--") or stripped.startswith("/-") or stripped.startswith("-/"):
                continue
            if " sorry" in f" {stripped} " or stripped == "sorry":
                sorry_hits.append(f"{lf.name}:{lineno}")
            if stripped.startswith("axiom "):
                custom_axioms.append(f"{lf.name}:{lineno}:{stripped}")
    if sorry_hits:
        raise RuntimeError(f"Forbidden sorry tokens found: {sorry_hits}")
    if custom_axioms:
        raise RuntimeError(f"Forbidden custom axiom declarations found: {custom_axioms}")

    axiom_lines = [line.strip() for line in combined.splitlines() if "depends on axioms:" in line or "does not depend on any axioms" in line]
    return {
        "schema": "espressovm-lean-audit-v1",
        "lean_version": version,
        "lake_build_ok": True,
        "sorry_tokens_found": 0,
        "custom_axioms_found": 0,
        "sorryAx_detected": False,
        "audited_theorem_count": len(axiom_lines),
        "axiom_inventory": axiom_lines,
        "allowed_standard_axioms": ["propext", "Quot.sound", "Classical.choice"],
        "scope": "Machine-checked Lean 4.19.0 compositional assurance modules; native Core semantics and crypto primitives remain explicit external assumptions in Assumptions.lean.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="espressovm", description="EspressoVM assurance and verification CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_acct = sub.add_parser("account", help="Run static Script resource accounting (20 published + 1,388 wrapper frontier)")
    p_acct.add_argument("--out", type=Path)

    p_qual = sub.add_parser("qualify", help="Generate EspressoVM-09 qualification assurance cases for the 6 wrappers")
    p_qual.add_argument("--out", type=Path)

    p_audit = sub.add_parser("audit", help="Run full offline model, policy, disclosure, numeric, and qualification audit")
    p_audit.add_argument("--out", type=Path)

    p_whir = sub.add_parser("bitvm3-whir", help="Run Phase 4 BitVM3 + WHIR compatibility and resource study")
    p_whir.add_argument("--out", type=Path)

    p_lean = sub.add_parser("verify-lean", help="Build Lean 4.19.0 framework and audit zero-sorry axiom inventory")
    p_lean.add_argument("--out", type=Path)

    p_arch = sub.add_parser("architectures", help="Compare monolithic, decoupled recovery, and independent watcher architectures")
    p_arch.add_argument("--watchers", type=int, default=3)
    p_arch.add_argument("--out", type=Path)

    p_rep = sub.add_parser("replicated-disclosure", help="Run replicated disclosure authority scenario and negative-control audit")
    p_rep.add_argument("--out", type=Path)

    p_repsvc = sub.add_parser("replicated-service", help="Run isolated multi-process replicated disclosure authority service audit")
    p_repsvc.add_argument("--out", type=Path)

    p_bft = sub.add_parser("bft-disclosure", help="Run isolated multi-process BFT disclosure authority audit (N=4/Q=3 & N=7/Q=5)")
    p_bft.add_argument("--out", type=Path)

    p_pqbft = sub.add_parser("pq-bft-disclosure", help="Run EspressoVM-14 PQ BFT disclosure authority audit (ML-DSA-44 & SLH-DSA)")
    p_pqbft.add_argument("--native-rust-bench", type=Path, default=None)
    p_pqbft.add_argument("--out", type=Path)

    p_sim = sub.add_parser("settlement-sim", help="Run EspressoVM-14 end-to-end settlement parameter sweep")
    p_sim.add_argument("--trials", type=int, default=400)
    p_sim.add_argument("--out", type=Path)

    p_exp = sub.add_parser("experimental-pq-consensus", help="Run EspressoVM-15 isolated experimental P2MR+CTV/TXHASH+SHRINCS consensus prototype")
    p_exp.add_argument("--offline", action="store_true", help="Skip live Bitcoin Core 31.1 negative control")
    p_exp.add_argument("--bitcoind-dir", type=Path, default=None)
    p_exp.add_argument("--out", type=Path)

    p_dlc = sub.add_parser("batch-dlc", help="Run EspressoVM-16 Batch DLC settlement model (SatsHedgeZero & Lightninger K=32..8192)")
    p_dlc.add_argument("--out", type=Path)

    p_th = sub.add_parser("thermal-reliability", help="Run EspressoVM-16 thermal-aware GPU scheduling & correlated-failure reliability audit")
    p_th.add_argument("--out", type=Path)

    p_ms = sub.add_parser("multisig-study", help="Run TL-ESPRESSO-01 Section 3 UTXORef multisignature compatibility study")
    p_ms.add_argument("--pqsb", type=Path, default=None, help="Optional PQSB checkout to execute live Core 31.1 regtest controls")
    p_ms.add_argument("--out", type=Path)

    p_sig = sub.add_parser("tl-signet-config", help="Emit or preflight TL-ESPRESSO-01 read-only Signet observer configuration")
    p_sig.add_argument("--preflight", action="store_true", help="Run offline Bitcoin Core 31.1 Signet genesis dry-run")
    p_sig.add_argument("--out", type=Path)

    p_tl = sub.add_parser("tl-espresso-demo", help="Run TL-ESPRESSO-01 3-participant 2-epoch isolated regtest demonstration")
    p_tl.add_argument("--pqsb", type=Path, required=True)
    p_tl.add_argument("--tradelayer-rust", type=Path, required=True)
    p_tl.add_argument("--utxoref", type=Path, required=True)
    p_tl.add_argument("--sidecar-bin", type=Path, required=True)
    p_tl.add_argument("--out", type=Path)

    p_md = sub.add_parser("tl-espresso-miner-direct-model", help="Compute P2Pool v2 / cooperating-miner consensus frontier and liveness model")
    p_md.add_argument("--out", type=Path)

    p_sig = sub.add_parser("tl-espresso-signet-demo", help="Run live 4-node custom BIP-325 Signet + P2Pool v2 + native Flock + TradeLayer-Rust E2E demo")
    p_sig.add_argument("--pqsb", type=Path, required=True)
    p_sig.add_argument("--tradelayer-rust", type=Path, required=True)
    p_sig.add_argument("--utxoref", type=Path, required=True)
    p_sig.add_argument("--sidecar-bin", type=Path, required=True)
    p_sig.add_argument("--pqgc05-bin", type=Path, required=True)
    p_sig.add_argument("--grinder-bin", type=Path, default=None)
    p_sig.add_argument("--out-demo", type=Path, default=RECEIPTS_DIR / "tl_espresso_signet_miner_direct_demo.json")
    p_sig.add_argument("--out-liveness", type=Path, default=RECEIPTS_DIR / "tl_espresso_miner_direct_liveness_model.json")
    p_sig.add_argument("--out-flock", type=Path, default=RECEIPTS_DIR / "tl_espresso_native_flock_proof_receipt.json")

    p_reg = sub.add_parser("regtest", help="Run isolated Bitcoin Core 31.1 regtest verification")
    p_reg.add_argument(
        "suite",
        choices=("boundaries", "bitvm3-whir", "wrapper-refinement", "liveness", "liveness-v2", "liveness-v3", "liveness-v4", "liveness-v5", "pq-comparator"),
    )
    p_reg.add_argument("--pqsb", type=Path, required=True, help="Path to clean EspressoSystems/PQSB checkout at 3580b122...")
    p_reg.add_argument("--binary-sha256", type=str, default=None)
    p_reg.add_argument("--out", type=Path)

    p_bun = sub.add_parser("bundle", help="Build and verify canonical pinned evidence bundle")
    p_bun.add_argument("--out", type=Path, default=RECEIPTS_DIR / "evidence_bundle.json")
    p_bun.add_argument("--producer-commit", type=str, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "account":
        _emit(full_accounting_report(), args.out)
    elif args.cmd == "qualify":
        _emit(generate_espressovm09_report(), args.out)
    elif args.cmd == "audit":
        report = {
            "schema": "espressovm-offline-audit-v1",
            "accounting": full_accounting_report(),
            "holding_policy": synthetic_holding_policy_matrix(),
            "disclosure_model": run_finite_disclosure_model(),
            "numeric_encodings": audit_numeric_encodings(),
            "qualification_09": generate_espressovm09_report(),
            "bitvm3_whir_study": build_bitvm3_whir_resource_study(),
        }
        _emit(report, args.out)
    elif args.cmd == "bitvm3-whir":
        _emit(build_bitvm3_whir_resource_study(), args.out)
    elif args.cmd == "architectures":
        _emit(build_architecture_comparison(watcher_count=args.watchers), args.out)
    elif args.cmd == "replicated-disclosure":
        _emit(run_replicated_disclosure_audit(), args.out)
    elif args.cmd == "replicated-service":
        _emit(run_multiprocess_disclosure_service_audit(), args.out)
    elif args.cmd == "bft-disclosure":
        _emit(run_bft_disclosure_service_audit(), args.out)
    elif args.cmd == "pq-bft-disclosure":
        _emit(run_pq_bft_disclosure_audit(native_rust_bench_path=args.native_rust_bench), args.out)
    elif args.cmd == "settlement-sim":
        _emit(run_end_to_end_settlement_simulation(receipts_dir=RECEIPTS_DIR, trials_per_cell=args.trials), args.out)
    elif args.cmd == "experimental-pq-consensus":
        _emit(
            run_experimental_pq_consensus_audit(
                run_stock_core_control=not args.offline,
                bitcoind_dir=args.bitcoind_dir,
            ),
            args.out,
        )
    elif args.cmd == "batch-dlc":
        _emit(build_batch_dlc_settlement_report(receipts_dir=RECEIPTS_DIR), args.out)
    elif args.cmd == "thermal-reliability":
        _emit(build_thermal_reliability_audit(receipts_dir=RECEIPTS_DIR), args.out)
    elif args.cmd == "multisig-study":
        if args.pqsb is not None:
            _emit(run_multisig_study_regtest(args.pqsb.resolve()), args.out)
        else:
            _emit(evaluate_multisig_compatibility_matrix(), args.out)
    elif args.cmd == "tl-signet-config":
        if args.preflight:
            _emit(run_signet_readonly_preflight(), args.out)
        else:
            _emit(build_signet_readonly_config().to_dict(), args.out)
    elif args.cmd == "tl-espresso-demo":
        _emit(
            run_tl_espresso_regtest_demo(
                pqsb_path=args.pqsb.resolve(),
                tradelayer_rust_dir=args.tradelayer_rust.resolve(),
                utxoref_dir=args.utxoref.resolve(),
                sidecar_bin=args.sidecar_bin.resolve(),
            ),
            args.out,
        )
    elif args.cmd == "tl-espresso-miner-direct-model":
        _emit(
            {
                "frontier": evaluate_miner_direct_frontier(),
                "liveness_model": compute_miner_direct_liveness_model(),
            },
            args.out,
        )
    elif args.cmd == "tl-espresso-signet-demo":
        res = run_tl_espresso_signet_miner_direct_demo(
            espressovm_root=RECEIPTS_DIR.parent,
            tradelayer_repo=args.tradelayer_rust.resolve(),
            utxoref_repo=args.utxoref.resolve(),
            sidecar_bin=args.sidecar_bin.resolve(),
            pqsb_path=args.pqsb.resolve(),
            pqgc05_bin=args.pqgc05_bin.resolve(),
            grinder_bin=args.grinder_bin.resolve() if args.grinder_bin else None,
        )
        _emit(res["demo_receipt"], args.out_demo)
        _emit(res["liveness_model"], args.out_liveness)
        _emit(res["flock_receipt"], args.out_flock)
    elif args.cmd == "verify-lean":
        _emit(verify_lean_framework(), args.out)
    elif args.cmd == "regtest":
        if args.suite == "boundaries":
            res = run_core31_boundary_controls(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "bitvm3-whir":
            res = run_bitvm3_whir_settlement_regtest(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "wrapper-refinement":
            res = run_core31_wrapper_refinement(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "liveness":
            res = run_core31_liveness_campaign(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "liveness-v2":
            res = run_core31_liveness_v2_campaign(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "liveness-v3":
            res = run_core31_liveness_v3_campaign(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        elif args.suite == "pq-comparator":
            res = run_native_pq_regtest_comparator(pqsb_dir=args.pqsb.resolve())
        elif args.suite == "liveness-v5":
            res = run_core31_liveness_v5_80w_gpu_campaign(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        else:
            res = run_core31_liveness_v4_hardware_gate_campaign(args.pqsb.resolve(), expected_binary_sha256=args.binary_sha256)
        _emit(res, args.out)
    elif args.cmd == "bundle":
        bundle = build_evidence_bundle(producer_commit=args.producer_commit)
        ok, errs = verify_evidence_bundle(bundle)
        if not ok:
            raise RuntimeError(f"bundle self-verification failed: {errs}")
        _emit(bundle, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
