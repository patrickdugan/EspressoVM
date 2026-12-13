"""Local public fixtures only. Keep all labels and ciphertext in disposable storage."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
binary = Path(sys.argv[1]).resolve()

def run(*args):
    return json.loads(subprocess.check_output(args, text=True))

def check():
    out = []
    with tempfile.TemporaryDirectory(prefix="pqgc06c2-") as work:
        work = Path(work)
        for scheme, expected in (("karatsuba", 2187), ("eval31", 837)):
            digests = set()
            for i in range(3):
                fixture = work / f"{scheme}-{i}.json"
                with fixture.open("w") as f:
                    subprocess.run(["node", str(root / "wire_field.js"), "--fixture", scheme, str(i)], stdout=f, check=True)
                session = work / f"{scheme}-{i}"
                p = run(str(binary), "produce", str(fixture), str(session))
                e = run(str(binary), "evaluate", str(fixture), str(session))
                assert p["logical_ands"] == e["logical_ands"] == expected
                assert p["graph_sha256"] == e["graph_sha256"]
                assert e["native_match"] and p["ciphertext_bytes"] == e["ciphertext_bytes"]
                assert p["physical_blocks"] * 16 == p["ciphertext_bytes"]
                assert 0 < p["physical_blocks"] <= expected
                digests.add(p["graph_sha256"])
                # Deliberately expose only aggregate counters and the public graph digest.
                out.append({"scheme": scheme, "fixture": i, **{k:v for k,v in p.items() if k != "action"},
                            "native_match": True, "evaluator_elapsed_us": e["elapsed_us"]})
                # Verify rejection of a selected-label mutation in a separate process.
                if i == 0:
                    path = session / "selected"
                    b = bytearray(path.read_bytes()); b[0] ^= 1; path.write_bytes(b)
                    bad = subprocess.run([str(binary), "evaluate", str(fixture), str(session)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    assert bad.returncode != 0
            assert len(digests) == 1, "input-dependent graph"
    return {"schema":"pqgc06c2-field-gsv/v1","component_only":True,"native_match_cases":len(out),
            "tampered_selected_label_rejected":2,"separate_os_processes":True,
            "fixtures":out,"complete_flock_verifier":False,"security_qualification":"UNVERIFIED",
            "custody_authorized":False,"release_qualified":False,"public_broadcast_allowed":False}

if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
