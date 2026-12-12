"""Read-only capacity plan for one volume holding W5 builds and both copies.

The 8 GiB build reserve and 2 GiB headroom are planning allowances. They are
not measurements or a guarantee. Run again before production of a stream.
Under WSL, obtain physical backing-volume free bytes independently on Windows.
This script neither discovers that volume nor repairs a stopped WSL instance.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import shutil

GIB = 1 << 30
W5_PAYLOAD_BYTES = 5_356_419_045
W5_CIPHERTEXT_BYTES = 5_347_382_976
MAX_BYTES = (1 << 63) - 1


def bounded_int(value, name, *, minimum=0, maximum=MAX_BYTES):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def assess(free_bytes, *, sessions=1, build_reserve=8*GIB, headroom=2*GIB,
           wsl=False, host_free_bytes=None):
    """Account for copies on a single volume; no space is reserved or written."""
    bounded_int(free_bytes, "free_bytes")
    bounded_int(sessions, "sessions", minimum=1, maximum=128)
    bounded_int(build_reserve, "build_reserve")
    bounded_int(headroom, "headroom")
    if type(wsl) is not bool:
        raise ValueError("wsl must be bool")
    if host_free_bytes is not None:
        bounded_int(host_free_bytes, "host_free_bytes")
    copies = 2 * W5_PAYLOAD_BYTES * sessions
    required = bounded_int(copies + build_reserve + headroom, "required_bytes")
    effective = min(free_bytes, host_free_bytes) if host_free_bytes is not None else free_bytes
    missing_host = wsl and host_free_bytes is None
    reason = ("physical_backing_capacity_unknown" if missing_host else
              "insufficient_free_bytes" if effective < required else "capacity_plan_satisfied")
    return {
        "schema": "pqgc06-resource-preflight/v1",
        "scope": "SINGLE_VOLUME_PLANNING_CHECK",
        "concurrent_sessions": sessions,
        "ciphertext_bytes_per_session": W5_CIPHERTEXT_BYTES,
        "accounted_payload_bytes_per_copy": W5_PAYLOAD_BYTES,
        "simultaneous_payload_copies": 2*sessions,
        "payload_copy_bytes": copies,
        "build_reserve_bytes": build_reserve,
        "headroom_bytes": headroom,
        "reserve_is_planning_allowance": True,
        "required_free_bytes": required,
        "filesystem_free_bytes": free_bytes,
        "wsl_detected": wsl,
        "supplied_physical_backing_free_bytes": host_free_bytes,
        "effective_free_bytes": None if missing_host else effective,
        "capacity_plan_satisfied": reason == "capacity_plan_satisfied",
        "reason": reason,
        "bytes_allocated": 0,
        "files_deleted": 0,
        "settlement_authorized": False,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("workspace", type=Path, help="existing volume holding build, source and receive copies")
    p.add_argument("--sessions", type=int, default=1, help="simultaneous sessions on this volume")
    p.add_argument("--build-reserve-bytes", type=int, default=8*GIB)
    p.add_argument("--headroom-bytes", type=int, default=2*GIB)
    p.add_argument("--host-free-bytes", type=int, help="independently measured physical backing-volume capacity")
    a = p.parse_args()
    try:
        path = a.workspace.resolve(strict=True)
        if not path.is_dir():
            raise ValueError("workspace must be an existing directory")
        release = platform.release().casefold()
        result = assess(shutil.disk_usage(path).free, sessions=a.sessions,
                        build_reserve=a.build_reserve_bytes, headroom=a.headroom_bytes,
                        wsl="microsoft" in release or "wsl" in release,
                        host_free_bytes=a.host_free_bytes)
        result["workspace"] = str(path)
    except (OSError, ValueError) as e:
        print(json.dumps({"capacity_plan_satisfied": False, "reason": str(e)}, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["capacity_plan_satisfied"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
