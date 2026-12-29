"""EspressoVM-14 Objective 2: Native Post-Quantum BFT Disclosure Authority.

Replaces the classical Ed25519 replica authentication dependency from
`bft_disclosure.py` with NIST-standardized post-quantum signature arms:
  - **ML-DSA-44 (NIST FIPS 204, Category 2, lattice-based):**
    `pk = 1,312 B`, `sig = 2,420 B`
  - **SLH-DSA-SHA2-128f (NIST FIPS 205, Category 1, hash-based fast):**
    `pk = 32 B`, `sig = 17,088 B`
  - **SLH-DSA-SHA2-128s (NIST FIPS 205, Category 1, hash-based small):**
    `pk = 32 B`, `sig = 7,856 B`
compared head-to-head against the **Ed25519** classical baseline across BOTH:
  - `N = 4, Q = 3, f = 1` (`2Q = 6 > 5 = N + f`, `Q = 3 <= 3 = N - f`)
  - `N = 7, Q = 5, f = 2` (`2Q = 10 > 9 = N + f`, `Q = 5 <= 5 = N - f`)

Monotonic-storage support:
  - First probes physical TPM 2.0 / HSM monotonic counter interfaces
    (Linux `/dev/tpmrm0`, `/dev/tpm0`, `tpm2_nvread`/`tpm2_nvincrement`;
    Windows TBS/TPM privilege gate).
  - Where physical TPM/HSM access is unavailable, explicitly falls back to
    `SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED` (`provides_physical_hardware_assurance = False`).

Safety boundary: owned synthetic mock payloads and ephemeral synthetic keys ONLY.
No Bitcoin keys, no public sockets, no committed secrets.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

from .bft_disclosure import (
    GENESIS_CHAIN_HASH,
    SimulatedMonotonicCounterBackend,
    canonical_reservation_digest,
    handover_signing_bytes,
    membership_digest,
    replica_vote_signing_bytes,
    verify_ed25519_rfc8032_vector,
)
from .pq_sigs import (
    ML_DSA_44_PK_BYTES,
    ML_DSA_44_SIG_BYTES,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_128S,
    SUPPORTED_PQ_SCHEMES,
    derive_scheme_keypair,
    scheme_sign_hex,
    scheme_verify_hex,
)


# ---------------------------------------------------------------------------
# Cross-Validated NIST FIPS 204 / FIPS 205 Reference Vectors (from fips204/fips205 0.5.0)
# ---------------------------------------------------------------------------

SCHEME_SPECS: dict[str, dict[str, Any]] = {
    "Ed25519": {
        "standard": "RFC 8032",
        "post_quantum": False,
        "cryptographic_family": "elliptic_curve_edwards25519",
        "nist_category": 0,
        "pk_bytes": 32,
        "sig_bytes": 64,
    },
    "ML-DSA-44": {
        "standard": "NIST FIPS 204",
        "post_quantum": True,
        "cryptographic_family": "module_lattice_mlwe_msis",
        "nist_category": 2,
        "pk_bytes": ML_DSA_44_PK_BYTES,
        "sig_bytes": ML_DSA_44_SIG_BYTES,
    },
    "SLH-DSA-SHA2-128f": {
        "standard": "NIST FIPS 205",
        "post_quantum": True,
        "cryptographic_family": "stateless_hash_based_sha256",
        "nist_category": 1,
        "pk_bytes": SLH_DSA_SHA2_128F.pk_bytes,
        "sig_bytes": SLH_DSA_SHA2_128F.sig_bytes,
    },
    "SLH-DSA-SHA2-128s": {
        "standard": "NIST FIPS 205",
        "post_quantum": True,
        "cryptographic_family": "stateless_hash_based_sha256",
        "nist_category": 1,
        "pk_bytes": SLH_DSA_SHA2_128S.pk_bytes,
        "sig_bytes": SLH_DSA_SHA2_128S.sig_bytes,
    },
}


# ---------------------------------------------------------------------------
# Physical TPM 2.0 / HSM Monotonic Counter Interface + Honest Fallback Probe
# ---------------------------------------------------------------------------

_TPM_NV_INDEX_RE = re.compile(r"^0x[0-9a-fA-F]{1,8}$")
_ALLOWED_TPM_DEVICES = frozenset({"/dev/tpmrm0", "/dev/tpm0"})
_MAX_TPM_INCREMENT_STEP = 1024
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_exact_int(val: object) -> bool:
    return type(val) is int


def _is_strict_hex(val: object, exact_bytes: int | None = None) -> bool:
    if not isinstance(val, str):
        return False
    if exact_bytes is not None:
        if len(val) != exact_bytes * 2:
            return False
    elif len(val) % 2 != 0:
        return False
    return all(ch in _HEX_CHARS for ch in val)


class PhysicalTpmMonotonicCounterBackend:
    """Optional Linux TPM 2.0 NV monotonic-counter backend (requires `/dev/tpmrm0` + `tpm2-tools`).

    Only instantiated when `probe_physical_monotonic_storage()["hardware_tpm_hsm_available"]`
    is True and the operator supplies a dedicated pre-provisioned TPM NV index handle.
    """

    backend_kind = "PHYSICAL_TPM2_NV_MONOTONIC_COUNTER"
    provides_physical_hardware_assurance = True

    def __init__(self, nv_index: str, device_path: str = "/dev/tpmrm0") -> None:
        if not isinstance(nv_index, str) or not _TPM_NV_INDEX_RE.fullmatch(nv_index):
            raise ValueError(f"invalid TPM NV index handle: {nv_index!r}")
        if not isinstance(device_path, str) or device_path not in _ALLOWED_TPM_DEVICES:
            raise ValueError(f"unsupported TPM device path: {device_path!r}")
        self.nv_index = nv_index
        self.device_path = device_path

    def read(self) -> int:
        env = dict(os.environ)
        env["TPM2TOOLS_TCTI"] = f"device:{self.device_path}"
        out = subprocess.check_output(
            ["tpm2_nvread", self.nv_index, "--size", "8"],
            env=env,
            timeout=10,
        )
        if len(out) != 8:
            raise RuntimeError(f"TPM NV read returned {len(out)} bytes, expected 8")
        return int.from_bytes(out, "big")

    def increment_to(self, new_value: int) -> int:
        if not _is_exact_int(new_value):
            raise ValueError("TPM NV counter target must be an integer")
        cur = self.read()
        if new_value <= cur:
            raise RuntimeError(f"TPM NV counter violation: requested {new_value} <= {cur}")
        steps = new_value - cur
        if steps > _MAX_TPM_INCREMENT_STEP:
            raise ValueError(f"TPM NV increment step {steps} exceeds safety cap {_MAX_TPM_INCREMENT_STEP}")
        env = dict(os.environ)
        env["TPM2TOOLS_TCTI"] = f"device:{self.device_path}"
        for _ in range(steps):
            subprocess.run(
                ["tpm2_nvincrement", self.nv_index],
                env=env,
                check=True,
                timeout=10,
            )
        after = self.read()
        if after < new_value:
            raise RuntimeError(f"TPM NV counter failed to reach {new_value} (observed {after})")
        return after


def probe_physical_monotonic_storage() -> dict[str, Any]:
    """Probe physical TPM 2.0 / HSM monotonic counter availability honestly."""
    sys_name = platform.system()
    tpm_devices = [p for p in ("/dev/tpmrm0", "/dev/tpm0") if os.path.exists(p)]
    readable_devices = [p for p in tpm_devices if os.access(p, os.R_OK | os.W_OK)]
    tpm2_tools_present = bool(shutil.which("tpm2_nvread") and shutil.which("tpm2_nvincrement"))
    pkcs11_module = os.environ.get("ESPRESSOVM_PKCS11_MODULE", "")
    pkcs11_present = bool(pkcs11_module and os.path.exists(pkcs11_module))

    windows_tbs_admin = False
    windows_tpm_present = False
    if sys_name == "Windows":
        try:
            import ctypes
            windows_tbs_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            windows_tbs_admin = False
        windows_tpm_present = os.path.exists(r"C:\Windows\System32\tbs.dll")

    hardware_available = bool((readable_devices and tpm2_tools_present) or pkcs11_present)
    if hardware_available:
        active_backend = PhysicalTpmMonotonicCounterBackend.backend_kind
        reason = "Physical TPM 2.0 / PKCS#11 monotonic counter accessible."
    else:
        active_backend = SimulatedMonotonicCounterBackend.backend_kind
        if sys_name == "Windows":
            reason = (
                "Windows tbs.dll present but unprivileged process cannot provision TPM 2.0 NV "
                "monotonic counters without elevated admin / HSM credentials; using explicitly "
                "labeled simulated out-of-band monotonic storage."
            )
        else:
            reason = (
                "No accessible /dev/tpmrm0 or /dev/tpm0 device with tpm2-tools or PKCS#11 HSM "
                "in this execution environment; using explicitly labeled simulated out-of-band "
                "monotonic storage."
            )

    return {
        "platform": sys_name,
        "tpm_devices_found": tpm_devices,
        "tpm_devices_rw_accessible": readable_devices,
        "tpm2_tools_installed": tpm2_tools_present,
        "pkcs11_hsm_available": pkcs11_present,
        "windows_tbs_dll_present": windows_tpm_present,
        "windows_admin_privileges": windows_tbs_admin,
        "hardware_tpm_hsm_available": hardware_available,
        "active_backend_kind": active_backend,
        "provides_physical_hardware_assurance": hardware_available,
        "reason": reason,
    }


# ---------------------------------------------------------------------------
# Length-Prefixed Framing Over Loopback TCP (Supports Large SLH-DSA Signatures)
# ---------------------------------------------------------------------------

def _send_framed_json(conn: socket.socket, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    conn.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF before framed payload completed")
        buf.extend(chunk)
    return bytes(buf)


def _recv_framed_json(conn: socket.socket) -> dict[str, Any]:
    hdr = _recv_exact(conn, 4)
    (length,) = struct.unpack(">I", hdr)
    if length > 16 * 1024 * 1024:
        raise ValueError(f"framed payload exceeds 16 MiB limit: {length}")
    raw = _recv_exact(conn, length)
    return json.loads(raw.decode("utf-8"))


def _pq_rpc(port: int, payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        _send_framed_json(sock, payload)
        return _recv_framed_json(sock)


# ---------------------------------------------------------------------------
# Independent Public-Key-Only PQ BFT Certificate, Fraud Proof & Handover Verifiers
# ---------------------------------------------------------------------------

def verify_pq_bft_certificate(
    cert: dict[str, Any],
    *,
    pubkeys_by_id: dict[str, str],
    expected_scheme: str,
    expected_n: int,
    expected_q: int,
    expected_f: int,
) -> tuple[bool, list[str]]:
    """Independently verify a PQ BFT reservation certificate using ONLY public keys."""
    errors: list[str] = []
    if not isinstance(cert, dict):
        return False, ["certificate_not_a_dict"]
    if cert.get("signature_scheme") != expected_scheme:
        errors.append("signature_scheme_mismatch")
    if (
        not (_is_exact_int(expected_n) and _is_exact_int(expected_q) and _is_exact_int(expected_f))
        or expected_n < 1
        or expected_q < 1
        or expected_f < 0
        or not (2 * expected_q > expected_n + expected_f and expected_q <= expected_n - expected_f)
    ):
        errors.append("quorum_parameters_violate_bft_bounds")
    votes = cert.get("votes", [])
    if not isinstance(votes, list) or len(votes) < expected_q:
        errors.append("insufficient_votes_for_quorum")
        return False, errors

    cluster_id = cert.get("cluster_id")
    config_epoch = cert.get("config_epoch")
    res_id = cert.get("reservation_id")
    pol_dig = cert.get("policy_digest")
    pay_sha = cert.get("payload_sha256")
    if (
        not isinstance(cluster_id, str)
        or "|" in cluster_id
        or not _is_exact_int(config_epoch)
        or config_epoch < 0
        or not isinstance(res_id, str)
        or not isinstance(pol_dig, str)
        or not isinstance(pay_sha, str)
    ):
        return False, errors + ["malformed_certificate_header"]

    if "reservation_digest" in cert:
        expected_dig = canonical_reservation_digest(
            cluster_id=cluster_id,
            config_epoch=config_epoch,
            reservation_id=res_id,
            policy_digest=pol_dig,
            payload_sha256=pay_sha,
        )
        rec_dig = cert.get("reservation_digest")
        if not isinstance(rec_dig, str) or not hmac.compare_digest(rec_dig, expected_dig):
            errors.append("reservation_digest_mismatch")

    expected_spec = SCHEME_SPECS.get(expected_scheme)
    if expected_spec is None:
        errors.append("unsupported_scheme")
        return False, errors

    seen_ids: set[int] = set()
    valid_count = 0
    for v in votes:
        if not isinstance(v, dict):
            errors.append("malformed_vote_entry")
            continue
        rid = v.get("replica_id")
        if not _is_exact_int(rid) or rid < 0 or rid >= expected_n:
            errors.append(f"replica_id_out_of_range:{rid}")
            continue
        if rid in seen_ids:
            errors.append(f"duplicate_replica_vote:{rid}")
            continue
        seen_ids.add(rid)
        pub_hex = pubkeys_by_id.get(str(rid))
        if not pub_hex:
            errors.append(f"unknown_replica:{rid}")
            continue
        if not _is_strict_hex(pub_hex, expected_spec["pk_bytes"]):
            errors.append(f"bad_pubkey_length:{rid}")
            continue
        sig_hex = v.get("signature_hex")
        if not _is_strict_hex(sig_hex, expected_spec["sig_bytes"]):
            errors.append(f"bad_signature_length:{rid}")
            continue
        v_epoch = v.get("config_epoch")
        v_mc = v.get("monotonic_counter")
        v_eh = v.get("entry_hash")
        if (
            v.get("cluster_id") != cluster_id
            or not _is_exact_int(v_epoch)
            or v_epoch != config_epoch
            or v.get("reservation_id") != res_id
            or v.get("policy_digest") != pol_dig
            or v.get("payload_sha256") != pay_sha
            or not _is_exact_int(v_mc)
            or v_mc < 0
            or not isinstance(v_eh, str)
            or "|" in v_eh
        ):
            errors.append(f"vote_binding_mismatch:{rid}")
            continue
        msg = replica_vote_signing_bytes(
            cluster_id=cluster_id,
            config_epoch=config_epoch,
            replica_id=rid,
            reservation_id=res_id,
            policy_digest=pol_dig,
            payload_sha256=pay_sha,
            monotonic_counter=v_mc,
            entry_hash=v_eh,
        )
        if not scheme_verify_hex(expected_scheme, pub_hex, msg, sig_hex):
            errors.append(f"invalid_pq_signature:{rid}")
            continue
        valid_count += 1

    if valid_count < expected_q:
        errors.append("distinct_valid_replicas_below_quorum")
    return len(errors) == 0, errors


def verify_pq_equivocation_fraud_proof(
    proof: dict[str, Any],
    *,
    pubkeys_by_id: dict[str, str],
    expected_scheme: str,
) -> bool:
    """Verify a PQ equivocation fraud proof (same replica signed two conflicting payloads)."""
    if not isinstance(proof, dict) or expected_scheme not in SCHEME_SPECS:
        return False
    v1 = proof.get("vote_1")
    v2 = proof.get("vote_2")
    if not isinstance(v1, dict) or not isinstance(v2, dict):
        return False
    rid1, rid2 = v1.get("replica_id"), v2.get("replica_id")
    if not (_is_exact_int(rid1) and _is_exact_int(rid2)) or rid1 != rid2 or rid1 < 0:
        return False
    cid1, cid2 = v1.get("cluster_id"), v2.get("cluster_id")
    if not (isinstance(cid1, str) and isinstance(cid2, str)) or cid1 != cid2 or "|" in cid1:
        return False
    ep1, ep2 = v1.get("config_epoch"), v2.get("config_epoch")
    if not (_is_exact_int(ep1) and _is_exact_int(ep2)) or ep1 != ep2 or ep1 < 0:
        return False
    res1, res2 = v1.get("reservation_id"), v2.get("reservation_id")
    if not (isinstance(res1, str) and isinstance(res2, str)) or res1 != res2:
        return False
    pay1, pay2 = v1.get("payload_sha256"), v2.get("payload_sha256")
    pol1, pol2 = v1.get("policy_digest"), v2.get("policy_digest")
    if not all(isinstance(x, str) for x in (pay1, pay2, pol1, pol2)):
        return False
    if pay1 == pay2 and pol1 == pol2:
        return False
    spec = SCHEME_SPECS[expected_scheme]
    pub_hex = pubkeys_by_id.get(str(rid1))
    if not _is_strict_hex(pub_hex, spec["pk_bytes"]):
        return False
    for v in (v1, v2):
        mc = v.get("monotonic_counter")
        eh = v.get("entry_hash")
        sig_hex = v.get("signature_hex")
        if (
            not _is_exact_int(mc)
            or mc < 0
            or not isinstance(eh, str)
            or "|" in eh
            or not _is_strict_hex(sig_hex, spec["sig_bytes"])
        ):
            return False
        msg = replica_vote_signing_bytes(
            cluster_id=cid1,
            config_epoch=ep1,
            replica_id=rid1,
            reservation_id=res1,
            policy_digest=str(v["policy_digest"]),
            payload_sha256=str(v["payload_sha256"]),
            monotonic_counter=mc,
            entry_hash=eh,
        )
        if not scheme_verify_hex(expected_scheme, pub_hex, msg, sig_hex):
            return False
    return True


def verify_pq_handover_certificate(
    cert: dict[str, Any],
    *,
    old_pubkeys_by_id: dict[str, str],
    expected_scheme: str,
    old_n: int,
    old_q: int,
) -> tuple[bool, list[str]]:
    """Independently verify a PQ Epoch-1 -> Epoch-2 membership handover certificate."""
    errors: list[str] = []
    if not isinstance(cert, dict):
        return False, ["handover_cert_not_a_dict"]
    if cert.get("signature_scheme") != expected_scheme:
        errors.append("handover_scheme_mismatch")
    expected_spec = SCHEME_SPECS.get(expected_scheme)
    if expected_spec is None:
        return False, errors + ["unsupported_scheme"]
    if not (_is_exact_int(old_n) and _is_exact_int(old_q)) or old_n < 1 or old_q < 1 or old_q > old_n:
        return False, errors + ["invalid_old_quorum_parameters"]
    sigs = cert.get("signatures")
    if not isinstance(sigs, list) or len(sigs) < old_q:
        errors.append("insufficient_handover_signatures")
        return False, errors

    cluster_id = cert.get("cluster_id")
    old_epoch = cert.get("old_epoch")
    new_epoch = cert.get("new_epoch")
    new_n = cert.get("new_n")
    new_q = cert.get("new_q")
    new_f = cert.get("new_f")
    new_mem = cert.get("new_membership_digest")
    state_root = cert.get("state_root_digest")
    if (
        not isinstance(cluster_id, str)
        or not isinstance(new_mem, str)
        or not isinstance(state_root, str)
        or any("|" in s for s in (cluster_id, new_mem, state_root))
        or not all(_is_exact_int(x) for x in (old_epoch, new_epoch, new_n, new_q, new_f))
    ):
        return False, errors + ["malformed_handover_header"]
    if old_epoch < 0 or new_epoch <= old_epoch:
        errors.append("non_monotonic_handover_epoch")
    if (
        new_n < 1
        or new_q < 1
        or new_f < 0
        or not (2 * new_q > new_n + new_f and new_q <= new_n - new_f)
    ):
        errors.append("new_epoch_quorum_parameters_violate_bft_bounds")
    if errors:
        return False, errors

    msg = handover_signing_bytes(
        cluster_id=cluster_id,
        old_epoch=old_epoch,
        new_epoch=new_epoch,
        new_n=new_n,
        new_q=new_q,
        new_f=new_f,
        new_membership_digest=new_mem,
        state_root_digest=state_root,
    )
    seen: set[int] = set()
    valid_count = 0
    for item in sigs:
        if not isinstance(item, dict):
            errors.append("malformed_handover_sig_entry")
            continue
        rid = item.get("replica_id")
        sig_hex = item.get("signature_hex")
        if not _is_exact_int(rid) or rid in seen or rid < 0 or rid >= old_n:
            errors.append(f"invalid_or_dup_handover_replica:{rid}")
            continue
        seen.add(rid)
        pub_hex = old_pubkeys_by_id.get(str(rid))
        if (
            not _is_strict_hex(pub_hex, expected_spec["pk_bytes"])
            or not _is_strict_hex(sig_hex, expected_spec["sig_bytes"])
            or not scheme_verify_hex(expected_scheme, pub_hex, msg, sig_hex)
        ):
            errors.append(f"invalid_handover_pq_sig:{rid}")
            continue
        valid_count += 1
    if valid_count < old_q:
        errors.append("distinct_handover_signers_below_old_q")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Durable PQ BFT Replica Store & Loopback TCP Server
# ---------------------------------------------------------------------------

class PqBftReplicaStore:
    def __init__(
        self,
        *,
        cluster_id: str,
        config_epoch: int,
        replica_id: int,
        scheme: str,
        data_dir: Path,
        seed_hex: str,
        nv_counter: SimulatedMonotonicCounterBackend | None = None,
        byzantine_equivocate: bool = False,
    ) -> None:
        self.cluster_id = cluster_id
        self.config_epoch = config_epoch
        self.replica_id = replica_id
        self.scheme = scheme
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.pub_hex, self.sk_hex = derive_scheme_keypair(scheme, bytes.fromhex(seed_hex))
        self.nv_counter = nv_counter
        self.byzantine_equivocate = byzantine_equivocate
        self.rollback_detected_on_boot = False
        self.boot_nv_value = 0
        self.boot_db_counter = 0

        self.db_path = self.data_dir / f"pq_replica_{replica_id}.sqlite3"
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pq_reservations (
                reservation_id TEXT PRIMARY KEY,
                policy_digest TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                raw_payload_hex TEXT NOT NULL,
                monotonic_counter INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signature_hex TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pq_meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )
            """
        )
        self.conn.commit()
        self._lock = threading.Lock()
        self._check_boot_rollback()

    def _get_db_counter_and_head(self) -> tuple[int, str]:
        row = self.conn.execute(
            "SELECT monotonic_counter, entry_hash FROM pq_reservations ORDER BY monotonic_counter DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return 0, GENESIS_CHAIN_HASH
        return int(row[0]), str(row[1])

    def _check_boot_rollback(self) -> None:
        db_cnt, db_head = self._get_db_counter_and_head()
        self.boot_db_counter = db_cnt
        if self.nv_counter is not None:
            nv_val, nv_head = self.nv_counter.read()
            self.boot_nv_value = nv_val
            if db_cnt != nv_val or db_head != nv_head:
                self.rollback_detected_on_boot = True

    def _sign_vote(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        payload_sha256: str,
        monotonic_counter: int,
        entry_hash: str,
    ) -> dict[str, Any]:
        msg = replica_vote_signing_bytes(
            cluster_id=self.cluster_id,
            config_epoch=self.config_epoch,
            replica_id=self.replica_id,
            reservation_id=reservation_id,
            policy_digest=policy_digest,
            payload_sha256=payload_sha256,
            monotonic_counter=monotonic_counter,
            entry_hash=entry_hash,
        )
        t0 = time.perf_counter()
        sig_hex = scheme_sign_hex(self.scheme, self.sk_hex, msg)
        sign_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "cluster_id": self.cluster_id,
            "config_epoch": self.config_epoch,
            "replica_id": self.replica_id,
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": payload_sha256,
            "monotonic_counter": monotonic_counter,
            "entry_hash": entry_hash,
            "signature_hex": sig_hex,
            "sign_ms": sign_ms,
        }

    def handle_reserve(
        self, *, reservation_id: str, policy_digest: str, raw_payload_hex: str
    ) -> dict[str, Any]:
        with self._lock:
            raw_bytes = bytes.fromhex(raw_payload_hex)
            payload_sha256 = hashlib.sha256(raw_bytes).hexdigest()

            if self.rollback_detected_on_boot and not self.byzantine_equivocate:
                return {
                    "ok": False,
                    "reason": "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER",
                    "replica_id": self.replica_id,
                    "boot_db_counter": self.boot_db_counter,
                    "boot_nv_value": self.boot_nv_value,
                }

            existing = self.conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, monotonic_counter, entry_hash, signature_hex "
                "FROM pq_reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()

            if existing is not None:
                ex_pol, ex_sha, ex_raw, ex_cnt, ex_eh, ex_sig = existing
                if ex_pol == policy_digest and ex_sha == payload_sha256:
                    return {
                        "ok": True,
                        "idempotent": True,
                        "vote": {
                            "cluster_id": self.cluster_id,
                            "config_epoch": self.config_epoch,
                            "replica_id": self.replica_id,
                            "reservation_id": reservation_id,
                            "policy_digest": ex_pol,
                            "payload_sha256": ex_sha,
                            "monotonic_counter": int(ex_cnt),
                            "entry_hash": ex_eh,
                            "signature_hex": ex_sig,
                            "sign_ms": 0.0,
                        },
                    }
                if self.byzantine_equivocate:
                    cur_cnt, prev_h = self._get_db_counter_and_head()
                    fake_cnt = cur_cnt + 1
                    fake_eh = hashlib.sha256(
                        f"byz|{self.replica_id}|{fake_cnt}|{prev_h}|{reservation_id}|{payload_sha256}".encode()
                    ).hexdigest()
                    vote = self._sign_vote(
                        reservation_id=reservation_id,
                        policy_digest=policy_digest,
                        payload_sha256=payload_sha256,
                        monotonic_counter=fake_cnt,
                        entry_hash=fake_eh,
                    )
                    return {"ok": True, "byzantine_equivocation_emitted": True, "vote": vote}
                return {
                    "ok": False,
                    "reason": "CONFLICTING_RESERVATION_LOCKED",
                    "replica_id": self.replica_id,
                    "locked_payload_sha256": ex_sha,
                }

            cur_cnt, prev_h = self._get_db_counter_and_head()
            next_cnt = cur_cnt + 1
            entry_hash = hashlib.sha256(
                f"{self.cluster_id}|{self.config_epoch}|{self.replica_id}|{next_cnt}|{prev_h}|{reservation_id}|{policy_digest}|{payload_sha256}".encode()
            ).hexdigest()
            if self.nv_counter is not None:
                nv_val, nv_head = self.nv_counter.read()
                if (cur_cnt != nv_val or prev_h != nv_head) and not self.byzantine_equivocate:
                    self.rollback_detected_on_boot = True
                    return {
                        "ok": False,
                        "reason": "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER",
                        "replica_id": self.replica_id,
                    }
                if cur_cnt == nv_val:
                    self.nv_counter.advance(cur_cnt, entry_hash)
            vote = self._sign_vote(
                reservation_id=reservation_id,
                policy_digest=policy_digest,
                payload_sha256=payload_sha256,
                monotonic_counter=next_cnt,
                entry_hash=entry_hash,
            )
            self.conn.execute(
                "INSERT INTO pq_reservations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    reservation_id,
                    policy_digest,
                    payload_sha256,
                    raw_payload_hex,
                    next_cnt,
                    prev_h,
                    entry_hash,
                    vote["signature_hex"],
                ),
            )
            self.conn.commit()
            return {"ok": True, "idempotent": False, "vote": vote}

    def handle_read(self, reservation_id: str) -> dict[str, Any]:
        with self._lock:
            row = self.conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, monotonic_counter, entry_hash, signature_hex "
                "FROM pq_reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                return {"ok": False, "reason": "NOT_FOUND"}
            return {
                "ok": True,
                "replica_id": self.replica_id,
                "policy_digest": row[0],
                "payload_sha256": row[1],
                "raw_payload_hex": row[2],
                "vote": {
                    "cluster_id": self.cluster_id,
                    "config_epoch": self.config_epoch,
                    "replica_id": self.replica_id,
                    "reservation_id": reservation_id,
                    "policy_digest": row[0],
                    "payload_sha256": row[1],
                    "monotonic_counter": int(row[3]),
                    "entry_hash": row[4],
                    "signature_hex": row[5],
                },
            }

    def handle_sign_handover(self, req: dict[str, Any]) -> dict[str, Any]:
        msg = handover_signing_bytes(
            cluster_id=self.cluster_id,
            old_epoch=self.config_epoch,
            new_epoch=int(req["new_epoch"]),
            new_n=int(req["new_n"]),
            new_q=int(req["new_q"]),
            new_f=int(req["new_f"]),
            new_membership_digest=str(req["new_membership_digest"]),
            state_root_digest=str(req["state_root_digest"]),
        )
        sig_hex = scheme_sign_hex(self.scheme, self.sk_hex, msg)
        return {"ok": True, "replica_id": self.replica_id, "signature_hex": sig_hex}

    def handle_inspect(self) -> dict[str, Any]:
        db_cnt, head = self._get_db_counter_and_head()
        return {
            "ok": True,
            "pid": os.getpid(),
            "replica_id": self.replica_id,
            "scheme": self.scheme,
            "pubkey_hex": self.pub_hex,
            "db_counter": db_cnt,
            "head_hash": head,
            "rollback_detected_on_boot": self.rollback_detected_on_boot,
            "boot_db_counter": self.boot_db_counter,
            "boot_nv_value": self.boot_nv_value,
        }


def _serve_pq_replica_forever(
    *,
    cluster_id: str,
    config_epoch: int,
    replica_id: int,
    scheme: str,
    data_dir: Path,
    seed_hex: str,
    nv_counter_path: Path | None,
    port_file: Path,
    byzantine_equivocate: bool,
) -> None:
    nv = SimulatedMonotonicCounterBackend(nv_counter_path) if nv_counter_path is not None else None
    store = PqBftReplicaStore(
        cluster_id=cluster_id,
        config_epoch=config_epoch,
        replica_id=replica_id,
        scheme=scheme,
        data_dir=data_dir,
        seed_hex=seed_hex,
        nv_counter=nv,
        byzantine_equivocate=byzantine_equivocate,
    )
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    port_file.write_text(json.dumps({"port": port, "pid": os.getpid(), "pubkey_hex": store.pub_hex}), encoding="utf-8")

    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(30.0)
                try:
                    req = _recv_framed_json(conn)
                    op = req.get("op")
                    if op == "ping":
                        resp: dict[str, Any] = {"ok": True, "pid": os.getpid(), "replica_id": replica_id}
                    elif op == "inspect":
                        resp = store.handle_inspect()
                    elif op == "set_byzantine":
                        store.byzantine_equivocate = bool(req.get("enabled", False))
                        resp = {"ok": True, "byzantine_equivocate": store.byzantine_equivocate}
                    elif op == "reserve":
                        resp = store.handle_reserve(
                            reservation_id=str(req["reservation_id"]),
                            policy_digest=str(req["policy_digest"]),
                            raw_payload_hex=str(req["raw_payload_hex"]),
                        )
                    elif op == "read":
                        resp = store.handle_read(str(req["reservation_id"]))
                    elif op == "sign_handover":
                        resp = store.handle_sign_handover(req)
                    elif op == "shutdown":
                        _send_framed_json(conn, {"ok": True})
                        return
                    else:
                        resp = {"ok": False, "reason": f"unknown_op:{op}"}
                    _send_framed_json(conn, resp)
                except Exception as exc:
                    try:
                        _send_framed_json(conn, {"ok": False, "reason": str(exc)})
                    except Exception:
                        pass
    finally:
        srv.close()
        store.conn.close()


class PqMultiProcessBftCluster:
    """Manages N real loopback TCP replica OS processes for any supported signature scheme."""

    def __init__(
        self,
        root_dir: Path,
        *,
        cluster_id: str,
        config_epoch: int,
        scheme: str,
        n_replicas: int,
        quorum_size: int,
        f_byzantine: int,
        use_simulated_nv_counter: bool = True,
    ) -> None:
        if scheme not in SUPPORTED_PQ_SCHEMES:
            raise ValueError(f"unsupported scheme: {scheme}")
        self.root_dir = root_dir
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.cluster_id = cluster_id
        self.config_epoch = config_epoch
        self.scheme = scheme
        self.n = n_replicas
        self.q = quorum_size
        self.f = f_byzantine
        self.use_simulated_nv_counter = use_simulated_nv_counter
        self.nv_dir = self.root_dir / "simulated_nv_counters"
        self.nv_dir.mkdir(parents=True, exist_ok=True)

        self.seeds: dict[int, bytes] = {
            r: hashlib.sha256(
                f"espressovm14-pq-bft-seed|{cluster_id}|{scheme}|epoch-{config_epoch}|r-{r}".encode()
            ).digest()
            for r in range(n_replicas)
        }
        self.pubkeys_by_id: dict[str, str] = {}
        self.procs: dict[int, subprocess.Popen[bytes]] = {}
        self.ports: dict[int, int] = {}
        self.pids: dict[int, int] = {}

    def replica_dir(self, r: int) -> Path:
        return self.root_dir / f"replica_{r}"

    def nv_path(self, r: int) -> Path:
        return self.nv_dir / f"epoch_{self.config_epoch}_nv_{r}.json"

    def start_replica(self, r: int) -> int:
        pfile = self.root_dir / f"port_{r}.json"
        if pfile.exists():
            pfile.unlink()
        env = dict(os.environ)
        pkg_root = str(Path(__file__).resolve().parents[1])
        env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["ESPRESSOVM_PQ_REPLICA_SEED_HEX"] = self.seeds[r].hex()
        cmd = [
            sys.executable,
            "-m",
            "espressovm.pq_bft_disclosure",
            "--serve-pq-replica",
            "--cluster-id",
            self.cluster_id,
            "--epoch",
            str(self.config_epoch),
            "--replica-id",
            str(r),
            "--scheme",
            self.scheme,
            "--data-dir",
            str(self.replica_dir(r)),
            "--port-file",
            str(pfile),
        ]
        if self.use_simulated_nv_counter:
            cmd.extend(["--nv-counter", str(self.nv_path(r))])
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs[r] = proc
        deadline = time.time() + 60.0
        while time.time() < deadline:
            if pfile.exists() and pfile.stat().st_size > 10:
                meta = json.loads(pfile.read_text(encoding="utf-8"))
                self.ports[r] = int(meta["port"])
                self.pids[r] = int(meta["pid"])
                self.pubkeys_by_id[str(r)] = str(meta["pubkey_hex"])
                return self.pids[r]
            if proc.poll() is not None:
                raise RuntimeError(f"replica {r} ({self.scheme}) exited early with {proc.returncode}")
            time.sleep(0.02)
        raise TimeoutError(f"replica {r} ({self.scheme}) failed to boot")

    def start_all(self) -> dict[int, int]:
        # Boot all replicas concurrently so SLH-DSA keygen runs in parallel across processes
        with ThreadPoolExecutor(max_workers=self.n) as pool:
            futs = {r: pool.submit(self.start_replica, r) for r in range(self.n)}
            return {r: fut.result() for r, fut in futs.items()}

    def kill_replica_hard(self, r: int) -> None:
        proc = self.procs.pop(r, None)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        self.ports.pop(r, None)

    def stop_all(self) -> None:
        for r in list(self.procs.keys()):
            if r in self.ports:
                try:
                    _pq_rpc(self.ports[r], {"op": "shutdown"}, timeout=2.0)
                except Exception:
                    pass
            proc = self.procs.pop(r, None)
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        self.ports.clear()

    def reserve_bft_quorum(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        raw_payload: bytes,
        reachable_replicas: list[int] | None = None,
    ) -> dict[str, Any]:
        targets = (
            [r for r in range(self.n) if r in self.ports]
            if reachable_replicas is None
            else [r for r in reachable_replicas if r in self.ports]
        )
        req = {
            "op": "reserve",
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "raw_payload_hex": raw_payload.hex(),
        }
        t0 = time.perf_counter()
        votes: list[dict[str, Any]] = []
        rejections: list[dict[str, Any]] = []
        expected_pay_sha = hashlib.sha256(raw_payload).hexdigest()
        expected_spec = SCHEME_SPECS[self.scheme]
        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            futs = {r: pool.submit(_pq_rpc, self.ports[r], req) for r in targets}
            for r, fut in futs.items():
                try:
                    resp = fut.result()
                except Exception as exc:
                    rejections.append({"replica_id": r, "reason": str(exc)})
                    continue
                if resp.get("ok") and isinstance(resp.get("vote"), dict):
                    v = resp["vote"]
                    pub_hex = self.pubkeys_by_id.get(str(r), "")
                    v_rid = v.get("replica_id")
                    v_ep = v.get("config_epoch")
                    v_mc = v.get("monotonic_counter")
                    v_eh = v.get("entry_hash")
                    v_sig = v.get("signature_hex")
                    if (
                        _is_exact_int(v_rid)
                        and v_rid == r
                        and v.get("cluster_id") == self.cluster_id
                        and _is_exact_int(v_ep)
                        and v_ep == self.config_epoch
                        and v.get("reservation_id") == reservation_id
                        and v.get("policy_digest") == policy_digest
                        and v.get("payload_sha256") == expected_pay_sha
                        and _is_exact_int(v_mc)
                        and v_mc >= 0
                        and isinstance(v_eh, str)
                        and "|" not in v_eh
                        and _is_strict_hex(pub_hex, expected_spec["pk_bytes"])
                        and _is_strict_hex(v_sig, expected_spec["sig_bytes"])
                        and scheme_verify_hex(
                            self.scheme,
                            pub_hex,
                            replica_vote_signing_bytes(
                                cluster_id=self.cluster_id,
                                config_epoch=self.config_epoch,
                                replica_id=r,
                                reservation_id=reservation_id,
                                policy_digest=policy_digest,
                                payload_sha256=expected_pay_sha,
                                monotonic_counter=v_mc,
                                entry_hash=v_eh,
                            ),
                            v_sig,
                        )
                    ):
                        votes.append(v)
                    else:
                        rejections.append({"replica_id": r, "reason": "invalid_or_mismatched_vote"})
                else:
                    rejections.append({"replica_id": r, "reason": resp.get("reason", "unknown")})
        quorum_wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        votes.sort(key=lambda x: int(x["replica_id"]))

        if len(votes) < self.q:
            return {
                "committed": False,
                "votes": votes,
                "rejections": rejections,
                "quorum_wall_ms": quorum_wall_ms,
            }

        cert = {
            "schema": "espressovm-pq-bft-cert-v1",
            "signature_scheme": self.scheme,
            "cluster_id": self.cluster_id,
            "config_epoch": self.config_epoch,
            "n_replicas": self.n,
            "quorum_size": self.q,
            "f_byzantine": self.f,
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": hashlib.sha256(raw_payload).hexdigest(),
            "votes": votes[: self.q],
        }
        t_v0 = time.perf_counter()
        verified, errs = verify_pq_bft_certificate(
            cert,
            pubkeys_by_id=self.pubkeys_by_id,
            expected_scheme=self.scheme,
            expected_n=self.n,
            expected_q=self.q,
            expected_f=self.f,
        )
        verify_ms = round((time.perf_counter() - t_v0) * 1000.0, 2)
        cert_json_bytes = len(json.dumps(cert, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return {
            "committed": verified,
            "certificate_verified": verified,
            "verify_errors": errs,
            "certificate": cert,
            "all_votes": votes,
            "quorum_wall_ms": quorum_wall_ms,
            "cert_verify_py_ms": verify_ms,
            "cert_json_bytes": cert_json_bytes,
        }

    def recover_exact_bytes(
        self, reservation_id: str, reachable_replicas: list[int] | None = None
    ) -> dict[str, Any]:
        targets = (
            [r for r in range(self.n) if r in self.ports]
            if reachable_replicas is None
            else [r for r in reachable_replicas if r in self.ports]
        )
        by_sha: dict[str, list[dict[str, Any]]] = {}
        raw_by_sha: dict[str, str] = {}
        seen_replicas: set[int] = set()
        expected_spec = SCHEME_SPECS[self.scheme]
        for r in targets:
            if not _is_exact_int(r) or r < 0 or r >= self.n or r in seen_replicas:
                continue
            try:
                resp = _pq_rpc(self.ports[r], {"op": "read", "reservation_id": reservation_id})
            except Exception:
                continue
            if not (isinstance(resp, dict) and resp.get("ok")):
                continue
            v = resp.get("vote")
            sha = resp.get("payload_sha256")
            raw_hex = resp.get("raw_payload_hex")
            if not isinstance(v, dict) or not _is_strict_hex(sha, 32) or not _is_strict_hex(raw_hex):
                continue
            raw_bytes = bytes.fromhex(raw_hex)
            computed_sha = hashlib.sha256(raw_bytes).hexdigest()
            if not hmac.compare_digest(computed_sha, sha.lower()):
                continue
            v_rid = v.get("replica_id")
            v_cid = v.get("cluster_id")
            v_ep = v.get("config_epoch")
            v_res = v.get("reservation_id")
            v_pol = v.get("policy_digest")
            v_sha = v.get("payload_sha256")
            v_mc = v.get("monotonic_counter")
            v_eh = v.get("entry_hash")
            v_sig = v.get("signature_hex")
            pub_hex = self.pubkeys_by_id.get(str(r), "")
            if (
                not _is_exact_int(v_rid)
                or v_rid != r
                or v_cid != self.cluster_id
                or not _is_exact_int(v_ep)
                or v_ep != self.config_epoch
                or v_res != reservation_id
                or not isinstance(v_pol, str)
                or v_sha != sha
                or not _is_exact_int(v_mc)
                or v_mc < 0
                or not isinstance(v_eh, str)
                or "|" in v_eh
                or not _is_strict_hex(pub_hex, expected_spec["pk_bytes"])
                or not _is_strict_hex(v_sig, expected_spec["sig_bytes"])
            ):
                continue
            msg = replica_vote_signing_bytes(
                cluster_id=self.cluster_id,
                config_epoch=self.config_epoch,
                replica_id=r,
                reservation_id=reservation_id,
                policy_digest=v_pol,
                payload_sha256=sha,
                monotonic_counter=v_mc,
                entry_hash=v_eh,
            )
            if not scheme_verify_hex(self.scheme, pub_hex, msg, v_sig):
                continue
            seen_replicas.add(r)
            by_sha.setdefault(sha, []).append(v)
            raw_by_sha.setdefault(sha, raw_bytes.hex())
        min_honest = self.f + 1
        valid = [(sha, vs) for sha, vs in by_sha.items() if len(vs) >= min_honest]
        if len(valid) != 1:
            return {"recovered": False, "candidate_count": len(valid)}
        sha, vs = valid[0]
        return {
            "recovered": True,
            "payload_sha256": sha,
            "raw_payload_hex": raw_by_sha[sha],
            "matching_replicas": sorted(int(v["replica_id"]) for v in vs),
            "honest_support_count": len(vs),
            "threshold_f_plus_1": min_honest,
        }


# ---------------------------------------------------------------------------
# Per-Scheme Full Multi-Process BFT Benchmark & Fault-Tolerance Harness
# ---------------------------------------------------------------------------

def _median(vals: list[float]) -> float:
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return 0.0
    if n % 2 == 1:
        return round(s[n // 2], 3)
    return round(0.5 * (s[n // 2 - 1] + s[n // 2]), 3)


def _run_scheme_arm(
    tmp_root: Path,
    scheme: str,
    *,
    bench_commits: int,
    include_handover: bool,
    native_rust_bench: dict[str, Any] | None = None,
) -> dict[str, Any]:
    spec = SCHEME_SPECS[scheme]
    pol = hashlib.sha256(f"espressovm14-pq-policy|{scheme}".encode()).hexdigest()
    pay1 = f"SYNTHETIC_PQ_MOCK_PAYLOAD_A|{scheme}|EXACT_BYTES_001".encode()
    pay2 = f"SYNTHETIC_PQ_MOCK_PAYLOAD_B|{scheme}|CONFLICT_002".encode()

    # ---- N=4, Q=3, f=1 ----
    c4 = PqMultiProcessBftCluster(
        tmp_root / f"{scheme}_c4",
        cluster_id=f"espressovm14-pq-{scheme.lower()}",
        config_epoch=1,
        scheme=scheme,
        n_replicas=4,
        quorum_size=3,
        f_byzantine=1,
        use_simulated_nv_counter=True,
    )
    pids4 = c4.start_all()
    r4_commit = c4.reserve_bft_quorum(reservation_id="pq-claim-001", policy_digest=pol, raw_payload=pay1)
    cert4 = r4_commit["certificate"]

    # Negative verification controls: policy tamper, signature bit-flip, duplicate vote
    bad_pol = json.loads(json.dumps(cert4))
    bad_pol["policy_digest"] = "aa" * 32
    bad_pol_ok, _ = verify_pq_bft_certificate(
        bad_pol, pubkeys_by_id=c4.pubkeys_by_id, expected_scheme=scheme, expected_n=4, expected_q=3, expected_f=1
    )
    bad_sig = json.loads(json.dumps(cert4))
    orig_sig = bad_sig["votes"][0]["signature_hex"]
    flipped_byte = f"{(int(orig_sig[:2], 16) ^ 0xFF):02x}"
    bad_sig["votes"][0]["signature_hex"] = flipped_byte + orig_sig[2:]
    bad_sig_ok, _ = verify_pq_bft_certificate(
        bad_sig, pubkeys_by_id=c4.pubkeys_by_id, expected_scheme=scheme, expected_n=4, expected_q=3, expected_f=1
    )
    dup_cert = json.loads(json.dumps(cert4))
    dup_cert["votes"][1] = dup_cert["votes"][0]
    dup_ok, _ = verify_pq_bft_certificate(
        dup_cert, pubkeys_by_id=c4.pubkeys_by_id, expected_scheme=scheme, expected_n=4, expected_q=3, expected_f=1
    )

    # Benchmark commits on N=4, Q=3
    lat4_commit: list[float] = []
    lat4_verify: list[float] = []
    for idx in range(bench_commits):
        rb = c4.reserve_bft_quorum(
            reservation_id=f"bench4-{idx:02d}",
            policy_digest=pol,
            raw_payload=f"MOCK_PQ_BENCH4_{scheme}_{idx:02d}".encode(),
        )
        if not rb["committed"]:
            raise RuntimeError(f"{scheme} N=4 bench commit {idx} failed: {rb}")
        lat4_commit.append(rb["quorum_wall_ms"])
        lat4_verify.append(rb["cert_verify_py_ms"])

    # Snapshot replica 1 before rollback target commit
    r1_snap = tmp_root / f"{scheme}_r1_snap"
    c4.kill_replica_hard(1)
    shutil.copytree(c4.replica_dir(1), r1_snap)
    c4.start_replica(1)
    r4_pre_rb = c4.reserve_bft_quorum(
        reservation_id="pq-claim-rb", policy_digest=pol, raw_payload=b"MOCK_PQ_PRE_ROLLBACK"
    )

    # f=1 hard SIGKILL crash + availability + exact-byte recovery + restart
    old_pid0 = pids4[0]
    c4.kill_replica_hard(0)
    r4_rec = c4.recover_exact_bytes("pq-claim-001", reachable_replicas=[1, 2, 3])
    r4_avail = c4.reserve_bft_quorum(
        reservation_id="pq-claim-under-f1-crash",
        policy_digest=pol,
        raw_payload=b"MOCK_PQ_UNDER_F1_CRASH",
        reachable_replicas=[1, 2, 3],
    )
    new_pid0 = c4.start_replica(0)

    # 2-of-4 partition unavailable while preserving safety
    r4_unavail = c4.reserve_bft_quorum(
        reservation_id="pq-claim-part",
        policy_digest=pol,
        raw_payload=b"MOCK_PQ_PART",
        reachable_replicas=[2, 3],
    )

    # f=1 Byzantine equivocation blocked + PQ fraud proof
    _pq_rpc(c4.ports[1], {"op": "set_byzantine", "enabled": True})
    r4_equiv = c4.reserve_bft_quorum(
        reservation_id="pq-claim-001",
        policy_digest=pol,
        raw_payload=pay2,
        reachable_replicas=[1, 2, 3],
    )
    vote1_orig = next(v for v in r4_commit["all_votes"] if v["replica_id"] == 1)
    vote1_byz = next(v for v in r4_equiv["votes"] if v["replica_id"] == 1)
    fraud_proof = {"vote_1": vote1_orig, "vote_2": vote1_byz}
    fraud_ok = verify_pq_equivocation_fraud_proof(
        fraud_proof, pubkeys_by_id=c4.pubkeys_by_id, expected_scheme=scheme
    )
    _pq_rpc(c4.ports[1], {"op": "set_byzantine", "enabled": False})

    # Simulated monotonic-counter disk rollback detection
    c4.kill_replica_hard(1)
    shutil.rmtree(c4.replica_dir(1))
    shutil.copytree(r1_snap, c4.replica_dir(1))
    c4.start_replica(1)
    r1_insp = _pq_rpc(c4.ports[1], {"op": "inspect"})
    r1_rb_try = _pq_rpc(
        c4.ports[1],
        {
            "op": "reserve",
            "reservation_id": "pq-claim-rb",
            "policy_digest": pol,
            "raw_payload_hex": b"MOCK_PQ_POST_ROLLBACK_CONFLICT".hex(),
        },
    )

    # ---- N=7, Q=5, f=2 ----
    c7 = PqMultiProcessBftCluster(
        tmp_root / f"{scheme}_c7",
        cluster_id=f"espressovm14-pq-{scheme.lower()}",
        config_epoch=2,
        scheme=scheme,
        n_replicas=7,
        quorum_size=5,
        f_byzantine=2,
        use_simulated_nv_counter=True,
    )
    pids7 = c7.start_all()

    handover_result: dict[str, Any] | None = None
    if include_handover:
        new_mem_dig = membership_digest(c7.pubkeys_by_id, 7, 5, 2)
        state_root_dig = hashlib.sha256(
            json.dumps(
                {
                    "reservation_id": "pq-claim-001",
                    "policy_digest": pol,
                    "payload_sha256": hashlib.sha256(pay1).hexdigest(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        handover_sigs = []
        for r in (0, 2, 3):
            hs = _pq_rpc(
                c4.ports[r],
                {
                    "op": "sign_handover",
                    "new_epoch": 2,
                    "new_n": 7,
                    "new_q": 5,
                    "new_f": 2,
                    "new_membership_digest": new_mem_dig,
                    "state_root_digest": state_root_dig,
                },
            )
            handover_sigs.append({"replica_id": hs["replica_id"], "signature_hex": hs["signature_hex"]})
        handover_cert = {
            "schema": "espressovm-pq-bft-handover-cert-v1",
            "signature_scheme": scheme,
            "cluster_id": c4.cluster_id,
            "old_epoch": 1,
            "new_epoch": 2,
            "new_n": 7,
            "new_q": 5,
            "new_f": 2,
            "new_membership_digest": new_mem_dig,
            "state_root_digest": state_root_dig,
            "signatures": handover_sigs,
        }
        ho_ok, ho_errs = verify_pq_handover_certificate(
            handover_cert, old_pubkeys_by_id=c4.pubkeys_by_id, expected_scheme=scheme, old_n=4, old_q=3
        )
        handover_result = {
            "handover_certificate_verified": ho_ok,
            "handover_errors": ho_errs,
            "handover_cert_json_bytes": len(
                json.dumps(handover_cert, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ),
            "handover_certificate": handover_cert if scheme in ("ML-DSA-44", "SLH-DSA-SHA2-128s") else None,
        }

    r7_commit = c7.reserve_bft_quorum(reservation_id="pq-claim-001", policy_digest=pol, raw_payload=pay1)
    cert7 = r7_commit["certificate"]
    lat7_commit: list[float] = []
    lat7_verify: list[float] = []
    for idx in range(bench_commits):
        rb = c7.reserve_bft_quorum(
            reservation_id=f"bench7-{idx:02d}",
            policy_digest=pol,
            raw_payload=f"MOCK_PQ_BENCH7_{scheme}_{idx:02d}".encode(),
        )
        if not rb["committed"]:
            raise RuntimeError(f"{scheme} N=7 bench commit {idx} failed: {rb}")
        lat7_commit.append(rb["quorum_wall_ms"])
        lat7_verify.append(rb["cert_verify_py_ms"])

    # f=2 simultaneous SIGKILL crashes + availability + exact-byte recovery
    c7.kill_replica_hard(0)
    c7.kill_replica_hard(1)
    r7_avail = c7.reserve_bft_quorum(
        reservation_id="pq-claim-under-f2-crash",
        policy_digest=pol,
        raw_payload=b"MOCK_PQ_UNDER_F2_CRASH",
        reachable_replicas=[2, 3, 4, 5, 6],
    )
    r7_rec = c7.recover_exact_bytes("pq-claim-001", reachable_replicas=[2, 3, 4, 5, 6])

    # f=2 simultaneous Byzantine equivocation blocked
    c7.start_replica(0)
    c7.start_replica(1)
    _pq_rpc(c7.ports[0], {"op": "set_byzantine", "enabled": True})
    _pq_rpc(c7.ports[1], {"op": "set_byzantine", "enabled": True})
    r7_equiv = c7.reserve_bft_quorum(
        reservation_id="pq-claim-001",
        policy_digest=pol,
        raw_payload=pay2,
    )
    _pq_rpc(c7.ports[0], {"op": "set_byzantine", "enabled": False})
    _pq_rpc(c7.ports[1], {"op": "set_byzantine", "enabled": False})

    # 3 > f=2 unavailable
    r7_unavail = c7.reserve_bft_quorum(
        reservation_id="pq-claim-3faults",
        policy_digest=pol,
        raw_payload=b"MOCK_PQ_3FAULTS",
        reachable_replicas=[3, 4, 5, 6],
    )

    c4.stop_all()
    c7.stop_all()

    native_info = (native_rust_bench or {}).get(scheme)
    native_n4_verify_ms = (
        round(3.0 * native_info["native_rust_verify_ms"]["median"], 4) if native_info else None
    )
    native_n7_verify_ms = (
        round(5.0 * native_info["native_rust_verify_ms"]["median"], 4) if native_info else None
    )
    # Parallel quorum sign in native Rust + ~2ms local loopback/WAL floor (reported separately from pure crypto)
    native_single_sign_ms = native_info["native_rust_sign_ms"]["median"] if native_info else None

    return {
        "scheme": scheme,
        "spec": spec,
        "native_rust_fips_benchmark": native_info,
        "N4_Q3_f1": {
            "N": 4,
            "Q": 3,
            "f": 1,
            "distinct_os_pids": len(set(pids4.values())),
            "pk_set_raw_bytes": 4 * spec["pk_bytes"],
            "quorum_sigs_raw_bytes": 3 * spec["sig_bytes"],
            "cert_json_bytes": r4_commit["cert_json_bytes"],
            "certificate_independently_verified": r4_commit["certificate_verified"],
            "tampered_policy_rejected": not bad_pol_ok,
            "tampered_signature_rejected": not bad_sig_ok,
            "duplicate_vote_rejected": not dup_ok,
            "survives_f1_sigkill_crash_availability": r4_avail["committed"],
            "exact_byte_recovery_after_f1_crash": (
                r4_rec["recovered"] and r4_rec["raw_payload_hex"] == pay1.hex()
            ),
            "restarted_replica_new_pid": new_pid0 != old_pid0,
            "unavailable_under_2_faults_preserving_safety": not r4_unavail["committed"],
            "f1_byzantine_equivocation_blocked": not r4_equiv["committed"],
            "f1_equivocation_fraud_proof_verified": fraud_ok,
            "simulated_nv_counter_detected_disk_rollback": (
                r1_insp["rollback_detected_on_boot"]
                and (not r1_rb_try["ok"])
                and r1_rb_try.get("reason") == "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER"
            ),
            "pre_rollback_commit_ok": r4_pre_rb["committed"],
            "bench_commits_count": bench_commits,
            "py_multiprocess_commit_ms": {
                "min": min(lat4_commit),
                "median": _median(lat4_commit),
                "max": max(lat4_commit),
            },
            "py_cert_verify_ms": {
                "min": min(lat4_verify),
                "median": _median(lat4_verify),
                "max": max(lat4_verify),
            },
            "native_rust_q3_verify_total_ms": native_n4_verify_ms,
            "native_rust_single_sign_ms": native_single_sign_ms,
            "pubkeys_by_id": c4.pubkeys_by_id,
            "sample_verifiable_certificate": cert4,
            "f1_equivocation_fraud_proof": fraud_proof,
        },
        "N7_Q5_f2": {
            "N": 7,
            "Q": 5,
            "f": 2,
            "distinct_os_pids": len(set(pids7.values())),
            "pk_set_raw_bytes": 7 * spec["pk_bytes"],
            "quorum_sigs_raw_bytes": 5 * spec["sig_bytes"],
            "cert_json_bytes": r7_commit["cert_json_bytes"],
            "certificate_independently_verified": r7_commit["certificate_verified"],
            "survives_f2_simultaneous_sigkill_crashes": r7_avail["committed"],
            "exact_byte_recovery_after_f2_crashes": (
                r7_rec["recovered"] and r7_rec["raw_payload_hex"] == pay1.hex()
            ),
            "f2_simultaneous_byzantine_equivocation_blocked": not r7_equiv["committed"],
            "unavailable_under_3_faults_preserving_safety": not r7_unavail["committed"],
            "bench_commits_count": bench_commits,
            "py_multiprocess_commit_ms": {
                "min": min(lat7_commit),
                "median": _median(lat7_commit),
                "max": max(lat7_commit),
            },
            "py_cert_verify_ms": {
                "min": min(lat7_verify),
                "median": _median(lat7_verify),
                "max": max(lat7_verify),
            },
            "native_rust_q5_verify_total_ms": native_n7_verify_ms,
            "native_rust_single_sign_ms": native_single_sign_ms,
            "pubkeys_by_id": c7.pubkeys_by_id,
            "sample_verifiable_certificate": cert7,
        },
        "epoch1_to_epoch2_handover": handover_result,
    }


def run_pq_bft_disclosure_audit(
    *,
    native_rust_bench_path: Path | None = None,
    bench_commits_fast: int = 6,
    bench_commits_slow: int = 2,
) -> dict[str, Any]:
    """Run complete EspressoVM-14 Objective 2 multi-scheme PQ BFT disclosure comparison."""
    if not verify_ed25519_rfc8032_vector():
        raise RuntimeError("Ed25519 RFC 8032 self-test failed")

    native_rust_schemes: dict[str, Any] = {}
    cross_validation_summary: dict[str, Any] = {}
    if native_rust_bench_path is not None and native_rust_bench_path.exists():
        raw = json.loads(native_rust_bench_path.read_text(encoding="utf-8"))
        msg = raw["msg_utf8"].encode("utf-8")
        for sname, sdata in raw.get("schemes", {}).items():
            native_rust_schemes[sname] = {
                "crates": raw.get("crates"),
                "standard": sdata["standard"],
                "nist_category": sdata["nist_category"],
                "pk_bytes": sdata["pk_bytes"],
                "sig_bytes": sdata["sig_bytes"],
                "trials": sdata["trials"],
                "native_rust_keygen_ms": sdata["native_rust_keygen_ms"],
                "native_rust_sign_ms": sdata["native_rust_sign_ms"],
                "native_rust_verify_ms": sdata["native_rust_verify_ms"],
            }
            vec = sdata.get("vector")
            if vec is not None:
                # Verify pure-Python verifies the exact Rust-generated FIPS signature
                rust_ver_ok = scheme_verify_hex(sname, vec["pk_hex"], msg, vec["sig_hex"])
                tamper_ok = not scheme_verify_hex(sname, vec["pk_hex"], msg + b"!", vec["sig_hex"])
                # Also check exact deterministic keygen/sign match for ML-DSA-44 and SLH-DSA-128f
                exact_match = None
                if sname == "ML-DSA-44":
                    from .pq_sigs import ml_dsa_44_keygen_from_seed, ml_dsa_44_sign
                    pk_py, sk_py = ml_dsa_44_keygen_from_seed(bytes.fromhex(vec["seed_hex"]))
                    sig_py = ml_dsa_44_sign(sk_py, msg)
                    exact_match = (pk_py.hex() == vec["pk_hex"] and sig_py.hex() == vec["sig_hex"])
                elif sname == "SLH-DSA-SHA2-128f":
                    from .pq_sigs import slh_dsa_keygen_from_seed, slh_dsa_sign
                    pk_py, sk_py = slh_dsa_keygen_from_seed(
                        bytes.fromhex(vec["sk_seed_hex"]),
                        bytes.fromhex(vec["sk_prf_hex"]),
                        bytes.fromhex(vec["pk_seed_hex"]),
                        SLH_DSA_SHA2_128F,
                    )
                    sig_py = slh_dsa_sign(sk_py, msg, SLH_DSA_SHA2_128F)
                    exact_match = (pk_py.hex() == vec["pk_hex"] and sig_py.hex() == vec["sig_hex"])
                elif sname == "SLH-DSA-SHA2-128s":
                    from .pq_sigs import slh_dsa_keygen_from_seed, slh_dsa_sign
                    pk_py, sk_py = slh_dsa_keygen_from_seed(
                        bytes.fromhex(vec["sk_seed_hex"]),
                        bytes.fromhex(vec["sk_prf_hex"]),
                        bytes.fromhex(vec["pk_seed_hex"]),
                        SLH_DSA_SHA2_128S,
                    )
                    sig_py = slh_dsa_sign(sk_py, msg, SLH_DSA_SHA2_128S)
                    exact_match = (pk_py.hex() == vec["pk_hex"] and sig_py.hex() == vec["sig_hex"])
                cross_validation_summary[sname] = {
                    "rust_crate": "fips204 0.5.0" if sname.startswith("ML-DSA") else "fips205 0.5.0",
                    "pure_python_verifies_rust_sig": rust_ver_ok,
                    "pure_python_rejects_tampered_msg": tamper_ok,
                    "bit_exact_keygen_and_sign_match": exact_match,
                }

    hw_probe = probe_physical_monotonic_storage()
    tmp_root = Path(tempfile.mkdtemp(prefix="espressovm14_pq_bft_"))
    try:
        arms: dict[str, Any] = {}
        arms["Ed25519"] = _run_scheme_arm(
            tmp_root, "Ed25519", bench_commits=bench_commits_fast, include_handover=False, native_rust_bench=native_rust_schemes
        )
        arms["ML-DSA-44"] = _run_scheme_arm(
            tmp_root, "ML-DSA-44", bench_commits=bench_commits_fast, include_handover=True, native_rust_bench=native_rust_schemes
        )
        arms["SLH-DSA-SHA2-128f"] = _run_scheme_arm(
            tmp_root, "SLH-DSA-SHA2-128f", bench_commits=bench_commits_fast, include_handover=True, native_rust_bench=native_rust_schemes
        )
        arms["SLH-DSA-SHA2-128s"] = _run_scheme_arm(
            tmp_root, "SLH-DSA-SHA2-128s", bench_commits=bench_commits_slow, include_handover=True, native_rust_bench=native_rust_schemes
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    comparison_table = []
    for sname in SUPPORTED_PQ_SCHEMES:
        a = arms[sname]
        comparison_table.append(
            {
                "scheme": sname,
                "standard": a["spec"]["standard"],
                "post_quantum": a["spec"]["post_quantum"],
                "pk_bytes": a["spec"]["pk_bytes"],
                "sig_bytes": a["spec"]["sig_bytes"],
                "n4_q3_cert_json_bytes": a["N4_Q3_f1"]["cert_json_bytes"],
                "n7_q5_cert_json_bytes": a["N7_Q5_f2"]["cert_json_bytes"],
                "n4_q3_py_commit_median_ms": a["N4_Q3_f1"]["py_multiprocess_commit_ms"]["median"],
                "n7_q5_py_commit_median_ms": a["N7_Q5_f2"]["py_multiprocess_commit_ms"]["median"],
                "n4_q3_py_verify_median_ms": a["N4_Q3_f1"]["py_cert_verify_ms"]["median"],
                "n7_q5_py_verify_median_ms": a["N7_Q5_f2"]["py_cert_verify_ms"]["median"],
                "native_rust_single_sign_ms": a["N4_Q3_f1"]["native_rust_single_sign_ms"],
                "native_rust_q3_verify_total_ms": a["N4_Q3_f1"]["native_rust_q3_verify_total_ms"],
                "native_rust_q5_verify_total_ms": a["N7_Q5_f2"]["native_rust_q5_verify_total_ms"],
                "size_ratio_vs_ed25519_n4": round(
                    a["N4_Q3_f1"]["cert_json_bytes"] / arms["Ed25519"]["N4_Q3_f1"]["cert_json_bytes"], 2
                ),
                "size_ratio_vs_ed25519_n7": round(
                    a["N7_Q5_f2"]["cert_json_bytes"] / arms["Ed25519"]["N7_Q5_f2"]["cert_json_bytes"], 2
                ),
            }
        )

    return {
        "schema": "espressovm-pq-bft-disclosure-audit-v1",
        "tranche": "EspressoVM-14",
        "mock_payloads_only": True,
        "classical_ed25519_dependency_replaced_in_pq_arms": True,
        "supported_pq_arms": ["ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"],
        "hardware_monotonic_storage_probe": hw_probe,
        "nist_rust_cross_validation": cross_validation_summary,
        "native_rust_fips_benchmarks": native_rust_schemes,
        "comparison_table": comparison_table,
        "arms": arms,
        "evidence_separation": {
            "abstract_bft_quorum_arithmetic": {
                "lean_module": "lean/EspressoVM/ByzantineDisclosure.lean",
                "sufficient_for_complete_bft_security": False,
            },
            "monotonic_storage_assurance": {
                "active_backend_kind": hw_probe["active_backend_kind"],
                "hardware_tpm_hsm_available": hw_probe["hardware_tpm_hsm_available"],
                "provides_physical_hardware_assurance": hw_probe["provides_physical_hardware_assurance"],
            },
            "cryptographic_assumption_comparison": {
                "Ed25519": "Classical ECDLP only (quantum-vulnerable via Shor's algorithm; retained strictly as control baseline).",
                "ML-DSA-44": "NIST FIPS 204 Module-LWE / Module-SIS lattice assumptions; compact certs (~15.5 KiB at Q=3) and sub-ms native signing/verification.",
                "SLH-DSA-SHA2-128f": "NIST FIPS 205 SHA-256 hash-only security (no lattice assumptions); 32 B public keys, fast signing (~16.8 ms native), larger certs (~103 KiB at Q=3).",
                "SLH-DSA-SHA2-128s": "NIST FIPS 205 SHA-256 hash-only security (no lattice assumptions); 32 B public keys, 2.17x smaller certs (~48 KiB at Q=3) and 2.9x faster verification (~0.35 ms native) at higher signing latency (~323 ms native).",
            },
            "distributed_protocol_scope": {
                "real_os_processes_loopback_tcp": True,
                "complete_asynchronous_bft_smr_consensus_claimed": False,
                "grants_onchain_pq_custody_certificate": False,
            },
        },
    }


def _cli() -> int:
    parser = argparse.ArgumentParser(description="EspressoVM-14 PQ BFT disclosure replica or audit")
    parser.add_argument("--serve-pq-replica", action="store_true")
    parser.add_argument("--cluster-id", type=str)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--replica-id", type=int)
    parser.add_argument("--scheme", type=str, default="ML-DSA-44")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--seed-hex", type=str)
    parser.add_argument("--nv-counter", type=Path, default=None)
    parser.add_argument("--port-file", type=Path)
    parser.add_argument("--byzantine-equivocate", action="store_true")
    parser.add_argument("--native-rust-bench", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.serve_pq_replica:
        seed_hex = args.seed_hex or os.environ.get("ESPRESSOVM_PQ_REPLICA_SEED_HEX")
        if not seed_hex:
            raise SystemExit("missing PQ replica seed hex (--seed-hex or ESPRESSOVM_PQ_REPLICA_SEED_HEX)")
        _serve_pq_replica_forever(
            cluster_id=args.cluster_id,
            config_epoch=args.epoch,
            replica_id=args.replica_id,
            scheme=args.scheme,
            data_dir=args.data_dir,
            seed_hex=seed_hex,
            nv_counter_path=args.nv_counter,
            port_file=args.port_file,
            byzantine_equivocate=args.byzantine_equivocate,
        )
        return 0
    res = run_pq_bft_disclosure_audit(native_rust_bench_path=args.native_rust_bench)
    text = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
