"""Execute native prover/strict decoder/exporter and independent wire replay.

Raw public fixture proofs, records and tapes stay under the disposable directory;
the only outputs are aggregate JSON receipts and public shape digests.
"""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import os

root=Path(__file__).resolve().parents[3]
here=Path(__file__).resolve().parent
sys.path[:0]=[str(root/"src"),str(root)]
from research.pqgc05.vectors import fixture
from research.shz_espresso_01.run_demo import build_canonical_shz_fixture_and_negatives

def main():
    binary=Path(sys.argv[1]).resolve()
    profile=sys.argv[2]
    assert profile in ("historical","shz")
    cases=([("valid"+str(i),fixture(i).encode()) for i in range(4)]
           if profile=="historical" else [("shz",build_canonical_shz_fixture_and_negatives()[1])])
    receipts=[]
    with tempfile.TemporaryDirectory(prefix="pqgc06c3-") as work:
        work=Path(work)
        for name,record in cases:
            path=work/(name+".bin")
            fm=work/(name+".fm06")
            tape=work/(name+".tape")
            path.write_bytes(record)
            subprocess.run([str(binary),"prove",str(path),str(fm)],check=True,stdout=subprocess.DEVNULL)
            subprocess.run([str(binary),"tape",str(path),str(fm),str(tape)],check=True)
            # Test the native data without emitting raw tape values.
            r=json.loads(subprocess.check_output(["node",str(here/"wire_replay.js"),str(tape)],text=True))
            assert r["all_native_values_match"] and r["transcript_accept_bit"]==1
            assert r["nonce_mutation_rejected"] and r["mutation_topology_equal"]
            assert r["profile_rows"]==(29 if profile=="historical" else 30)
            assert r["challenge_matches"]>0 and r["nonce_checks"]==r["nonce_passes"]
            receipts.append({"case":name,**r})
            tape.unlink()
        if profile=="historical":
            for i,(a,_) in enumerate(cases):
                for j,(b,_) in enumerate(cases):
                    if i!=j:
                        r=subprocess.run([str(binary),"verify",str(work/(b+".bin")),str(work/(a+".fm06"))],stdout=subprocess.DEVNULL)
                        assert r.returncode==3
            assert all(r["challenge_matches"]==772 and r["nonce_checks"]==201 for r in receipts)
            assert len({r["shape_digest"] for r in receipts})==1
            assert len({r["shape32"] for r in receipts})==1
    print(json.dumps({"schema":"pqgc06c3-native-wire-replay/v1","profile":profile,
        "cases":receipts,"native_substitution_rejects":12 if profile=="historical" else 0,
        "complete_flock_verifier":False,"garbled_execution":False,"physical_ciphertext_bytes":None,
        "security_qualification":"UNVERIFIED","custody_authorized":False,"release_qualified":False,
        "public_broadcast_allowed":False},indent=2,sort_keys=True))
if __name__=="__main__":
    main()
