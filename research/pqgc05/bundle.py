"""Verify the public staging evidence, independently of generated session files."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FILES = (
    ".github/workflows/pqgc05.yml", "docs/PQGC05_GOAL.md",
    "src/espressovm/artifact_admission.py", "tests/test_artifact_admission.py",
    "src/espressovm/pqgc_statement_reference.py", "tests/test_pqgc_statement_reference.py",
)
LOCAL = (
    "README.md", "bundle.py", "lifecycle.py", "main.rs", "native.sh", "relation.rs",
    "sessions.py", "vectors.py", "fallback/profile.sh", "fallback/session.rs",
    "fallback/settlement.rs", "receipts/native.txt", "receipts/dynamic.txt",
    "receipts/operations.txt", "receipts/oracle.json", "receipts/regtest.txt",
    "receipts/valid0.txt", "receipts/valid1.txt",
)


def check():
    receipts = HERE / "receipts"
    rows = (receipts / "native.txt").read_text().splitlines()
    oracle = json.loads((receipts / "oracle.json").read_bytes())
    assert len(oracle) == 23 and sum(r["reference"] for r in oracle.values()) == 4
    cases = [r.split() for r in rows if r.startswith("case ")]
    assert len(cases) == 23 and {r[1] for r in cases} == set(oracle)
    for _, name, _, _, proof, commitment, digest, result in cases:
        assert int(proof) == 163207 and int(commitment) == 4145 and len(digest) == 64
        expected = "Ok(())" if oracle[name]["reference"] else "Err(Wiring(Gkr(ProductMismatch)))"
        assert result == expected
    assert "controls substitution=12 public=12 proof_and_vk=5 parser=6" in rows
    lifecycle = json.loads((receipts / "regtest.txt").read_text().splitlines()[-1])
    assert lifecycle["sats"] == 97500 and lifecycle["fee"] == 2500
    assert not lifecycle["settlement_authorized"] and not lifecycle["funded_reject_lock"]
    for i in range(2):
        name = f"valid{i}"
        lines = (receipts / f"{name}.txt").read_text().splitlines()
        [s] = [json.loads(line[8:]) for line in lines if line.startswith("session ")]
        assert s["case"] == name and s["accepted"] is (i == 0)
        assert s["ciphertext_bytes"] == 334211436 * 16
        assert s["setup_bytes"] == 48 + 64 * 112359
        assert s["selected_bytes"] == 16 * 112358
        assert s["negative_controls"] == 5 and not s["settlement_authorized"]
    files = [ROOT / p for p in FILES] + [HERE / p for p in LOCAL]
    return {file.relative_to(ROOT).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
            for file in files}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    raw = (json.dumps(check(), sort_keys=True, indent=2) + "\n").encode()
    manifest = HERE / "bundle.json"
    if sys.argv[1:] == ["--write"]:
        manifest.write_bytes(raw)
    assert manifest.read_bytes() == raw, "evidence differs from manifest"
    print("PQGC05 bundle", hashlib.sha256(raw).hexdigest())
