"""Emit compact single-line GitHub Actions ::notice:: annotations for SHZ-ESPRESSO-01 receipts."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 2:
        print(
            "usage: emit_ci_notices.py <canonical_native_flock_receipt.json> <shz_espresso_01_receipt.json> [extra_title=path ...]",
            file=sys.stderr,
        )
        return 2
    canonical = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    receipt = json.loads(Path(args[1]).read_text(encoding="utf-8"))
    live = receipt["live_regtest_lifecycle"]
    live_flock = live["proof_backends"]["native_flock_live"]
    vault_snap = live["vault_snapshot"]
    controls = live["controls"]
    summary = {
        "canonical_verdict": receipt.get("canonical_native_flock_verdict", {}),
        "live_flock_status": live_flock.get("verification_status"),
        "live_flock_accepted": live_flock.get("proof_accepted"),
        "live_flock_proof_bytes": live_flock.get("proof_bytes"),
        "live_flock_neg_checked": live_flock.get("negative_controls_checked"),
        "live_flock_neg_rejected": live_flock.get("negative_controls_rejected"),
        "live_flock_reason": live_flock.get("reason"),
        "vault_status": vault_snap.get("status"),
        "auth_status": vault_snap.get("authorization_status"),
        "custody_authorized": vault_snap.get("custody_authorized"),
        "controls_all_true": all(bool(v) for v in controls.values()),
        "pqsb_l64_solve_seconds": controls.get("pqsb_l64_solve_seconds"),
        "signet_genesis": receipt["signet_readonly_verification"]["observed_genesis_hash"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    print(
        "::notice title=shz_espresso_01_canonical_flock_receipt::"
        + json.dumps(canonical, separators=(",", ":"), sort_keys=True)
    )
    print(
        "::notice title=shz_espresso_01_live_summary::"
        + json.dumps(summary, separators=(",", ":"), sort_keys=True)
    )
    for spec in args[2:]:
        title, path_str = spec.split("=", 1)
        data = json.loads(Path(path_str).read_text(encoding="utf-8"))
        print(f"::notice title={title}::" + json.dumps(data, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
