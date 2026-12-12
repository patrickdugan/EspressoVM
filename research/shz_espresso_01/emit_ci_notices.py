"""Emit compact single-line GitHub Actions ::notice:: annotations for SHZ-ESPRESSO-01 receipts."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print("usage: emit_ci_notices.py <canonical_native_flock_receipt.json> <shz_espresso_01_receipt.json>", file=sys.stderr)
        return 2
    canonical = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    receipt = json.loads(Path(args[1]).read_text(encoding="utf-8"))
    live = receipt["live_regtest_lifecycle"]
    live_flock = live["proof_backends"]["native_flock_live"]
    summary = {
        "canonical_prove_secs": canonical.get("prove_secs"),
        "canonical_verify_secs": canonical.get("verify_secs"),
        "canonical_proof_bytes": canonical.get("proof_bytes"),
        "live_flock_status": live_flock["status"],
        "live_flock_accepted": live_flock["accepted"],
        "live_flock_prove_secs": live_flock["evidence"].get("prove_secs"),
        "live_flock_verify_secs": live_flock["evidence"].get("verify_secs"),
        "live_flock_proof_bytes": live_flock["proof_bytes"],
        "live_flock_neg_checked": live_flock["negative_controls_checked"],
        "live_flock_neg_rejected": live_flock["negative_controls_rejected"],
        "vault_status": live["vault_snapshot"]["status"],
        "auth": live["vault_snapshot"]["authorization_status"],
        "controls_all_true": all(live["controls"].values()),
        "signet_genesis": receipt["signet_readonly_verification"]["observed_genesis_hash"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("::notice title=shz_espresso_01_canonical_flock_receipt::" + json.dumps(canonical, separators=(",", ":"), sort_keys=True))
    print("::notice title=shz_espresso_01_live_summary::" + json.dumps(summary, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
