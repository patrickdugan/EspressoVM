"""One authority writer. Exit 10 means consumed, 11 means injected process death."""
from pathlib import Path
import fcntl
import json
import os
import sys

from espressovm.bft_disclosure import SimulatedMonotonicCounterBackend
from espressovm.disclosure import DurableSQLiteLedger

root = Path(sys.argv[1])
sid, script, policy, fingerprint, op = json.load(sys.stdin)
with (root / "writer.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    db = DurableSQLiteLedger(root / "ledger.db")
    nv_path = root / (sid + ".nv")
    try:
        if op == "init":
            db.register_domain(sid, script, policy)
            SimulatedMonotonicCounterBackend(nv_path)
        else:
            if not nv_path.exists():
                sys.exit(10)
            nv = SimulatedMonotonicCounterBackend(nv_path)
            if db.get_record(sid).reserved_fingerprint is not None or nv.read()[0]:
                sys.exit(10)
            # Both persist before any selection. Either mark retires the domain.
            db.reserve(sid, fingerprint)
            nv.advance(0, fingerprint)
            if op == "crash":
                os._exit(11)
    finally:
        db.close()
