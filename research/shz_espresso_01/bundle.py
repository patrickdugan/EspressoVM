"""Deterministic public reproduction bundle builder and fail-closed auditor for SHZ-ESPRESSO-01."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RECEIPTS = HERE / "receipts"

PUBLIC_FILES = (
    "receipts/shz_espresso_01_receipt.json",
    "receipts/standard_bitcoin_compatibility.json",
    "receipts/STANDARD_BITCOIN_COMPATIBILITY.md",
    "receipts/signet-readonly.conf",
    "receipts/canonical_shz_pqgc05.bin",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_receipt_invariants(path: Path, *, require_live_flock: bool = False) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    assert d["schema"] == "shz-espresso-01-integration-receipt/v1"
    assert d["security_qualification"] == "UNVERIFIED"
    assert d["release_qualified"] is False
    assert d["disk_capacity_preflight"]["capacity_plan_satisfied"] is True

    acct = d["live_regtest_lifecycle"]["satoshi_accounting"]
    assert acct["exact_conservation_holds"] is True
    assert acct["protocol_fee_sats"] == 0
    assert (
        acct["withdrawn_to_beneficiary_sats"]
        + acct["remaining_rollover_vault_sats"]
        + acct["epoch_split_network_fee_sats"]
        + acct["terminal_withdrawal_network_fee_sats"]
        == acct["vault_funded_sats"]
    )
    ctrl = d["live_regtest_lifecycle"]["controls"]
    for k in (
        "pqsb_l64_model_verified",
        "pqsb_l64_standard_relay_allowed",
        "pqsb_l64_mined",
        "conflicting_pqsb_reservation_rejected",
        "bip68_premature_rejected",
        "bip68_mature_confirmed",
        "duplicate_withdrawal_rejected",
        "wrong_disprove_preimage_rejected",
        "core_restart_verified",
        "reorg_invalidate_reconsider_sticky_preserved",
        "fresh_rollover_utxo_unspent_135909_sats",
    ):
        assert ctrl[k] is True, f"control failed: {k}"

    auth = d["live_regtest_lifecycle"]["authorization_boundary"]
    assert auth["custody_authorized"] is False
    assert auth["bitvm_onchain_enforcement_complete"] is False
    assert auth["bitvm_proof_conditioned_status"] == "BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED"

    signet = d["signet_readonly_verification"]
    assert signet["genesis_matches_signet"] is True
    assert signet["broadcast_allowed"] is False
    assert signet["wallet_disabled_verified"] is True

    pb = d["live_regtest_lifecycle"]["proof_backends"]
    assert pb["complete_garbled_flock"]["verification_status"] == "BLOCKED_COMPILER_UNAVAILABLE"
    assert pb["risc0_testnet4_on_signet_control"]["verification_status"] == "BLOCKED_NETWORK_PROFILE_MISSING"
    assert pb["risc0_testnet4_on_signet_control"]["proof_accepted"] is False

    compat = d["standard_bitcoin_compatibility"]
    assert compat["ordinary_relay_passed_for_all_measured_roles"] is True
    assert compat["custom_miner_policy_dependency"] is False

    if require_live_flock:
        cf = d["canonical_native_flock_verdict"]
        lf = pb["native_flock_live"]
        assert cf is not None and cf["verification_status"] == "VERIFIED_LIVE" and cf["proof_accepted"] is True
        assert cf["negative_controls_checked"] == 3 and cf["negative_controls_rejected"] == 3
        assert cf["custody_authorized"] is False
        assert lf["verification_status"] == "VERIFIED_LIVE" and lf["proof_accepted"] is True
        assert lf["negative_controls_checked"] == 3 and lf["negative_controls_rejected"] == 3
        assert lf["custody_authorized"] is False

    return {
        "status": "RECEIPT_INVARIANTS_PASS",
        "require_live_flock": require_live_flock,
        "core_subversion": d["live_regtest_lifecycle"]["core_subversion"],
        "security_qualification": d["security_qualification"],
        "release_qualified": d["release_qualified"],
    }


def build_bundle() -> dict:
    entries = []
    sha_lines = []
    for rel in PUBLIC_FILES:
        p = HERE / rel
        if not p.is_file():
            raise FileNotFoundError(f"missing bundle member: {p}")
        digest = sha256_file(p)
        entries.append({"path": rel, "bytes": p.stat().st_size, "sha256": digest})
        sha_lines.append(f"{digest}  {rel}")
    opt_flock = HERE / "receipts/canonical_native_flock_receipt.json"
    if opt_flock.is_file():
        digest = sha256_file(opt_flock)
        rel = "receipts/canonical_native_flock_receipt.json"
        entries.append({"path": rel, "bytes": opt_flock.stat().st_size, "sha256": digest})
        sha_lines.append(f"{digest}  {rel}")

    bundle = {
        "schema": "shz-espresso-01-reproduction-bundle/v1",
        "files": entries,
        "security_qualification": "UNVERIFIED",
        "release_qualified": False,
    }
    (HERE / "bundle.json").write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (HERE / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8", newline="\n")
    return bundle


def verify_bundle() -> dict:
    b = json.loads((HERE / "bundle.json").read_text(encoding="utf-8"))
    for e in b["files"]:
        p = HERE / e["path"]
        actual = sha256_file(p)
        if actual != e["sha256"]:
            raise RuntimeError(f"hash mismatch for {e['path']}: got {actual}, expected {e['sha256']}")
    verify_receipt_invariants(HERE / "receipts/shz_espresso_01_receipt.json", require_live_flock=False)
    return {"status": "SHZ_ESPRESSO_01_BUNDLE_PASS", "files_verified": len(b["files"])}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("verify")
    p_vr = sub.add_parser("verify-receipt")
    p_vr.add_argument("path", type=Path)
    p_vr.add_argument("--require-live-flock", action="store_true")
    args = p.parse_args()
    if args.cmd == "build":
        out = build_bundle()
    elif args.cmd == "verify":
        out = verify_bundle()
    else:
        out = verify_receipt_invariants(args.path, require_live_flock=args.require_live_flock)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
