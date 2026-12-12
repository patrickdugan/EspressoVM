"""Verify the public prep bundle and rerun its cheap decoder protocol probe."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BASELINE = "9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e"
MEMBERS = {
    ".github/workflows/pqgc06-prep.yml",
    "research/pqgc06/REVIEW.md",
    "research/pqgc06/GOAL.md",
    "research/pqgc06/authority_probe.py",
    "research/pqgc06/resource_preflight.py",
    "research/pqgc06/verify_prep.py",
    "research/pqgc06/receipts/authority_probe.json",
    "research/pqgc06/receipts/pqgc05_review.json",
    "research/pqgc06/receipts/prep_verification.json",
    "tests/test_pqgc_resource_preflight.py",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    manifest = json.loads((ROOT / "research/pqgc06/bundle.json").read_bytes())
    require(manifest["schema"] == "pqgc06-preparation-bundle/v1", "bundle schema")
    require(manifest["baseline_commit"] == BASELINE, "baseline pin")
    require(manifest["settlement_authorized"] is False and
            manifest["release_qualified"] is False, "qualification flags")
    require(set(manifest["members"]) == MEMBERS, "member set")
    size = 0
    for name, entry in manifest["members"].items():
        raw = (ROOT / name).read_bytes()
        require(len(raw) == entry["bytes"], f"size: {name}")
        require(sha256(raw).hexdigest() == entry["sha256"], f"digest: {name}")
        size += len(raw)
    require(sha256((ROOT / "research/pqgc05/bundle.json").read_bytes()).hexdigest()
            == "28d73d8da31a97d102ef4838cec2ef3637397b391ea9b2d505a0485db4f014d3",
            "reviewed PQGC-05 manifest changed")
    probe = ROOT / "research/pqgc06/authority_probe.py"
    expected = (ROOT / "research/pqgc06/receipts/authority_probe.json").read_bytes()
    for options in ([], ["-O"]):
        actual = subprocess.check_output([sys.executable, *options, str(probe)],
                                         cwd=ROOT, timeout=30)
        require(actual == expected, f"authority probe reproducibility: {options}")
    print(json.dumps({"schema": manifest["schema"], "files": len(MEMBERS),
                      "member_bytes": size, "probe_runs": 2,
                      "probe_scope": "DECODER_PROTOCOL_MODEL", "verified": True,
                      "settlement_authorized": False, "release_qualified": False},
                     sort_keys=True))


if __name__ == "__main__":
    main()
