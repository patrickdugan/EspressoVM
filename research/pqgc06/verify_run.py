"""Verify both source trees by explicit allowlist. No generated session data."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
APP = HERE.parents[1]
SIDE = Path(sys.argv[1]).resolve()
RUN = HERE/"run.json"
LOCAL = """WITNESSES.md CONSTRUCTIONS.md README.md authority.py claim.py boundary.py
boundary.rs trace.rs decode.rs native.sh funded.py replay.rs wiring.rs record_target.rs verify_run.py
bundle.json receipts/hosted.json""".split()
TRANSPORT = "integrations/flock-gym/pqgc06/"


def hashes(root, paths):
    return {p:sha256((root/p).read_bytes()).hexdigest() for p in paths}


def main():
    files = hashes(APP, [".github/workflows/pqgc06.yml", "research/pqgc05/bundle.json"]+
                   ["research/pqgc06/"+p for p in LOCAL])
    side = hashes(SIDE, [".github/workflows/pqgc06-tiny.yml"]+
                  [TRANSPORT+p for p in ["build.sh", "test_tiny.py", "tiny.rs", ".gitignore",
                                         "README.md", "boolean.rs"]])
    raw = (json.dumps(dict(schema="pqgc06-reproduction/v1", status="STAGING_ONLY",
            security="UNVERIFIED", settlement_authorized=False, release_qualified=False,
            application=files, sidecar=side), indent=2, sort_keys=True)+"\n").encode()
    if sys.argv[2:] == ["--write"]:
        RUN.write_bytes(raw)
    if RUN.read_bytes() != raw:
        raise RuntimeError("run bundle mismatch")
    print("PQGC06 verified", len(files)+len(side), sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
