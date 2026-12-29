"""EspressoVM-13 Workstream B: Byzantine-Resilient Multi-Process Disclosure Authority.

Extends the EspressoVM-12 3-process CFT service (`replicated_service.py`) to real
isolated multi-process loopback TCP clusters testing:
  - `N = 4, Q = 3, f = 1` (`2Q = 6 > 5 = N + f`, `Q = 3 <= 3 = N - f`)
  - `N = 7, Q = 5, f = 2` (`2Q = 10 > 9 = N + f`, `Q = 5 <= 5 = N - f`)
  - Membership reconfiguration (`Epoch 1: N=4, Q=3` -> `Epoch 2: N=7, Q=5`) via
    an independently verifiable Epoch-1 quorum handover certificate.

Key assurance properties implemented and explicitly separated:
  1. **Authenticated replica identities (pure-Python RFC 8032 Ed25519):**
     Each replica holds a distinct synthetic ephemeral Ed25519 signing key; clients
     and independent third parties (such as BitVMArena) verify `BFTReservationCertificate`
     and `EquivocationFraudProof` artifacts using ONLY registered public keys.
  2. **Monotonic counter interface (`MonotonicCounterInterface`):**
     Probes host TPM/HSM hardware access first (`/dev/tpm*` on Linux; Windows TPM
     admin gate). When physical TPM/HSM access is unavailable, explicitly activates
     `SimulatedMonotonicCounterBackend` (`SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED`,
     `provides_physical_hardware_assurance = False`) stored out-of-band from the SQLite
     volume to demonstrate local rollback detection while preserving strict honesty
     about the absence of physical hardware root-of-trust.
  3. **Strict three-way evidence separation:**
     - Abstract BFT quorum arithmetic (`ByzantineDisclosure.lean`: `2Q > N+f`, `Q <= N-f`)
     - Hardware vs. simulated monotonic storage assurance
     - Live multi-process distributed implementation tests (crash recovery, equivocation
       resistance & fraud proofs, rollback detection, membership handover, exact-byte
       recovery, and `> f` negative controls) — explicitly NOT claiming complete
       asynchronous/partial-synchrony BFT view-change consensus security from quorum
       arithmetic alone.

Safety boundary: synthetic mock reservation payloads and ephemeral synthetic test
Ed25519 keys ONLY. No Bitcoin keys, no public sockets, no committed secrets.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (stdlib only, synthetic replica identity tests)
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow((_D * y * y + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    cur = pt
    k = s
    while k > 0:
        if k & 1:
            q = _ed_point_add(q, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return q


def _ed_point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _P - 2, _P)
    x = (x * zinv) % _P
    y = (y * zinv) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_point_decompress(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y_raw = int.from_bytes(b, "little")
    sign = y_raw >> 255
    y = y_raw & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


_GY = (4 * pow(5, _P - 2, _P)) % _P
_GX = _ed_recover_x(_GY, 0)
assert _GX is not None
_BASE = (_GX, _GY, 1, (_GX * _GY) % _P)


def _ed_secret_expand(seed32: bytes) -> tuple[int, bytes]:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h[:32], "little"), bytes(h[32:])


def ed25519_public_key_hex(seed32: bytes) -> str:
    a, _ = _ed_secret_expand(seed32)
    return _ed_point_compress(_ed_point_mul(a, _BASE)).hex()


def ed25519_sign_hex(seed32: bytes, msg: bytes) -> str:
    a, prefix = _ed_secret_expand(seed32)
    pub = _ed_point_compress(_ed_point_mul(a, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_pt = _ed_point_compress(_ed_point_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_pt + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return (r_pt + s.to_bytes(32, "little")).hex()


_MAX_TCP_LINE_BYTES = 16 * 1024 * 1024
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _is_strict_hex(val: object, exact_bytes: int | None = None) -> bool:
    if not isinstance(val, str):
        return False
    if exact_bytes is not None:
        if len(val) != exact_bytes * 2:
            return False
    elif len(val) % 2 != 0:
        return False
    return all(ch in _HEX_CHARS for ch in val)


def _is_exact_int(val: object) -> bool:
    return type(val) is int


def ed25519_verify_hex(pub_hex: str, msg: bytes, sig_hex: str) -> bool:
    if not _is_strict_hex(pub_hex, 32) or not _is_strict_hex(sig_hex, 64):
        return False
    try:
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _ed_point_decompress(pub)
    r_pt = _ed_point_decompress(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    lhs = _ed_point_compress(_ed_point_mul(s, _BASE))
    rhs = _ed_point_compress(_ed_point_add(r_pt, _ed_point_mul(k, a_pt)))
    return hmac.compare_digest(lhs, rhs)


# RFC 8032 Section 7.1 TEST 1 self-check helper
RFC8032_TEST1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
RFC8032_TEST1_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC8032_TEST1_SIG_EMPTY = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def verify_ed25519_rfc8032_vector() -> bool:
    return (
        ed25519_public_key_hex(RFC8032_TEST1_SEED) == RFC8032_TEST1_PUB
        and ed25519_sign_hex(RFC8032_TEST1_SEED, b"") == RFC8032_TEST1_SIG_EMPTY
        and ed25519_verify_hex(RFC8032_TEST1_PUB, b"", RFC8032_TEST1_SIG_EMPTY)
        and not ed25519_verify_hex(RFC8032_TEST1_PUB, b"\x00", RFC8032_TEST1_SIG_EMPTY)
    )


# ---------------------------------------------------------------------------
# Canonical Certificate Payloads & Independent Public-Key Verification
# ---------------------------------------------------------------------------

GENESIS_CHAIN_HASH = "0" * 64


def canonical_reservation_digest(
    *,
    cluster_id: str,
    config_epoch: int,
    reservation_id: str,
    policy_digest: str,
    payload_sha256: str,
) -> str:
    blob = json.dumps(
        {
            "cluster_id": cluster_id,
            "config_epoch": config_epoch,
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": payload_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def replica_vote_signing_bytes(
    *,
    cluster_id: str,
    config_epoch: int,
    replica_id: int,
    reservation_id: str,
    policy_digest: str,
    payload_sha256: str,
    monotonic_counter: int,
    entry_hash: str,
) -> bytes:
    if "|" in cluster_id or "|" in entry_hash:
        raise ValueError("delimiter_not_allowed_in_vote_signing_fields")
    res_dig = canonical_reservation_digest(
        cluster_id=cluster_id,
        config_epoch=config_epoch,
        reservation_id=reservation_id,
        policy_digest=policy_digest,
        payload_sha256=payload_sha256,
    )
    return (
        f"espressovm-bft-vote-v1|{cluster_id}|{config_epoch}|{replica_id}|"
        f"{res_dig}|{monotonic_counter}|{entry_hash}"
    ).encode("utf-8")


def handover_signing_bytes(
    *,
    cluster_id: str,
    old_epoch: int,
    new_epoch: int,
    new_n: int,
    new_q: int,
    new_f: int,
    new_membership_digest: str,
    state_root_digest: str,
) -> bytes:
    if any("|" in s for s in (cluster_id, new_membership_digest, state_root_digest)):
        raise ValueError("delimiter_not_allowed_in_handover_signing_fields")
    return (
        f"espressovm-bft-handover-v1|{cluster_id}|{old_epoch}->{new_epoch}|"
        f"{new_n}/{new_q}/{new_f}|{new_membership_digest}|{state_root_digest}"
    ).encode("utf-8")


def membership_digest(pubkeys_by_id: dict[str, str], n: int, q: int, f: int) -> str:
    blob = json.dumps(
        {"n": n, "q": q, "f": f, "pubkeys": {str(k): pubkeys_by_id[str(k)] for k in sorted(int(x) for x in pubkeys_by_id)}},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def verify_bft_reservation_certificate(
    cert: dict,
    *,
    pubkeys_by_id: dict[str, str],
    expected_n: int,
    expected_q: int,
    expected_f: int,
) -> tuple[bool, list[str]]:
    """Independently verify a BFT reservation certificate using ONLY public keys."""
    errors: list[str] = []
    if not isinstance(cert, dict):
        return False, ["certificate_not_a_dict"]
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
        or not _is_exact_int(config_epoch)
        or config_epoch < 0
        or not isinstance(res_id, str)
        or not isinstance(pol_dig, str)
        or not isinstance(pay_sha, str)
        or "|" in cluster_id
    ):
        return False, errors + ["malformed_certificate_header"]

    seen_ids: set[int] = set()
    expected_dig = canonical_reservation_digest(
        cluster_id=cluster_id,
        config_epoch=config_epoch,
        reservation_id=res_id,
        policy_digest=pol_dig,
        payload_sha256=pay_sha,
    )
    recorded_dig = cert.get("reservation_digest")
    if not isinstance(recorded_dig, str) or not hmac.compare_digest(recorded_dig, expected_dig):
        errors.append("reservation_digest_mismatch")

    valid_count = 0
    for v in votes:
        if not isinstance(v, dict):
            errors.append("malformed_vote_entry")
            continue
        rid = v.get("replica_id")
        mc = v.get("monotonic_counter")
        eh = v.get("entry_hash")
        sig_hex = v.get("signature_hex")
        if not _is_exact_int(rid) or rid < 0 or rid >= expected_n:
            errors.append(f"replica_id_out_of_range:{rid}")
            continue
        if rid in seen_ids:
            errors.append(f"duplicate_replica_vote:{rid}")
            continue
        seen_ids.add(rid)
        if not _is_exact_int(mc) or mc < 0 or not isinstance(eh, str) or "|" in eh or not isinstance(sig_hex, str):
            errors.append(f"malformed_vote_fields:{rid}")
            continue
        pk = pubkeys_by_id.get(str(rid))
        if not pk:
            errors.append(f"unknown_replica_pubkey:{rid}")
            continue
        msg = replica_vote_signing_bytes(
            cluster_id=cluster_id,
            config_epoch=config_epoch,
            replica_id=rid,
            reservation_id=res_id,
            policy_digest=pol_dig,
            payload_sha256=pay_sha,
            monotonic_counter=mc,
            entry_hash=eh,
        )
        if not ed25519_verify_hex(pk, msg, sig_hex):
            errors.append(f"invalid_ed25519_signature:{rid}")
            continue
        valid_count += 1

    if valid_count < expected_q:
        errors.append(f"valid_signatures_below_quorum:{valid_count}<{expected_q}")
    return (len(errors) == 0), errors


def verify_equivocation_fraud_proof(
    proof: dict,
    *,
    pubkeys_by_id: dict[str, str],
) -> bool:
    """Independently verify a cryptographic fraud proof showing one replica signed two conflicting payloads."""
    if not isinstance(proof, dict):
        return False
    v1 = proof.get("vote_1")
    v2 = proof.get("vote_2")
    if not isinstance(v1, dict) or not isinstance(v2, dict):
        return False
    rid1 = v1.get("replica_id")
    rid2 = v2.get("replica_id")
    if not (_is_exact_int(rid1) and _is_exact_int(rid2)) or rid1 != rid2 or rid1 < 0:
        return False
    cid1 = v1.get("cluster_id")
    cid2 = v2.get("cluster_id")
    if not (isinstance(cid1, str) and isinstance(cid2, str)) or cid1 != cid2 or "|" in cid1:
        return False
    ep1 = v1.get("config_epoch")
    ep2 = v2.get("config_epoch")
    if not (_is_exact_int(ep1) and _is_exact_int(ep2)) or ep1 != ep2 or ep1 < 0:
        return False
    res1 = v1.get("reservation_id")
    res2 = v2.get("reservation_id")
    if not (isinstance(res1, str) and isinstance(res2, str)) or res1 != res2:
        return False
    pay1, pay2 = v1.get("payload_sha256"), v2.get("payload_sha256")
    pol1, pol2 = v1.get("policy_digest"), v2.get("policy_digest")
    if not all(isinstance(x, str) for x in (pay1, pay2, pol1, pol2)):
        return False
    if pay1 == pay2 and pol1 == pol2:
        return False
    pk = pubkeys_by_id.get(str(rid1))
    if not pk:
        return False
    for v in (v1, v2):
        mc = v.get("monotonic_counter")
        eh = v.get("entry_hash")
        sig_hex = v.get("signature_hex")
        if not _is_exact_int(mc) or mc < 0 or not isinstance(eh, str) or "|" in eh or not isinstance(sig_hex, str):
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
        if not ed25519_verify_hex(pk, msg, sig_hex):
            return False
    return True


def verify_handover_certificate(
    cert: dict,
    *,
    old_pubkeys_by_id: dict[str, str],
    old_n: int,
    old_q: int,
) -> tuple[bool, list[str]]:
    """Independently verify an Epoch-transition handover certificate signed by >= Q_old replicas."""
    errors: list[str] = []
    if not isinstance(cert, dict):
        return False, ["handover_cert_not_a_dict"]
    if not (_is_exact_int(old_n) and _is_exact_int(old_q)) or old_n < 1 or old_q < 1 or old_q > old_n:
        return False, ["invalid_old_quorum_parameters"]
    sigs = cert.get("signatures")
    if not isinstance(sigs, list) or len(sigs) < old_q:
        return False, ["insufficient_handover_signatures"]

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
        return False, ["malformed_handover_header"]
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
    ok_cnt = 0
    for item in sigs:
        if not isinstance(item, dict):
            errors.append("malformed_handover_sig_entry")
            continue
        rid = item.get("replica_id")
        sig_hex = item.get("signature_hex")
        if not _is_exact_int(rid) or rid in seen or rid < 0 or rid >= old_n:
            errors.append(f"invalid_or_duplicate_handover_signer:{rid}")
            continue
        seen.add(rid)
        pk = old_pubkeys_by_id.get(str(rid))
        if not pk or not isinstance(sig_hex, str) or not ed25519_verify_hex(pk, msg, sig_hex):
            errors.append(f"invalid_handover_sig:{rid}")
            continue
        ok_cnt += 1
    if ok_cnt < old_q:
        errors.append("handover_valid_sigs_below_old_q")
    return (len(errors) == 0), errors


# ---------------------------------------------------------------------------
# Monotonic Counter Interface (Hardware Probe + Explicitly Labeled Simulator)
# ---------------------------------------------------------------------------

def probe_hardware_monotonic_counter() -> dict:
    """Inspect whether physical TPM/HSM monotonic-counter hardware is accessible without privilege escalation."""
    sys_name = platform.system()
    tpm_devs = [p for p in ("/dev/tpm0", "/dev/tpmrm0") if os.path.exists(p)]
    if tpm_devs:
        readable = any(os.access(p, os.R_OK | os.W_OK) for p in tpm_devs)
        return {
            "platform": sys_name,
            "hardware_tpm_hsm_available": readable,
            "device_paths": tpm_devs,
            "backend_selected": "HARDWARE_TPM_NV" if readable else "SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED",
            "provides_physical_hardware_assurance": readable,
            "reason": "tpm_device_rw_accessible" if readable else "tpm_device_present_but_permission_denied",
        }
    return {
        "platform": sys_name,
        "hardware_tpm_hsm_available": False,
        "device_paths": [],
        "backend_selected": "SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED",
        "provides_physical_hardware_assurance": False,
        "reason": (
            "no_dev_tpm_device_exposed_in_user_namespace"
            if sys_name != "Windows"
            else "windows_tpm_nv_requires_admin_privilege_unavailable_in_sandbox"
        ),
    }


def _write_and_fsync_text(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


class SimulatedMonotonicCounterBackend:
    """Explicitly labeled simulated out-of-band monotonic storage backend.

    Models the interface of an HSM/TPM monotonic NV counter + sealed state digest
    stored independently of a replica's VM/SQLite disk volume. Explicitly carries
    `provides_physical_hardware_assurance = False` so neither tests nor Arena
    evaluators can mistake software simulation for physical hardware security.
    """

    backend_kind = "SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED"
    provides_physical_hardware_assurance = False

    def __init__(self, nv_path: Path) -> None:
        self.nv_path = nv_path
        self.nv_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.nv_path.exists():
            _write_and_fsync_text(
                self.nv_path,
                json.dumps({"counter": 0, "chain_head_hash": GENESIS_CHAIN_HASH}, sort_keys=True),
            )

    def read(self) -> tuple[int, str]:
        data = json.loads(self.nv_path.read_text(encoding="utf-8"))
        return int(data["counter"]), str(data["chain_head_hash"])

    def advance(self, expected_counter: int, new_chain_head: str) -> tuple[int, str]:
        cur_c, _ = self.read()
        if expected_counter != cur_c:
            raise RuntimeError(f"monotonic_counter_mismatch: expected {expected_counter}, nv={cur_c}")
        nxt = cur_c + 1
        tmp = self.nv_path.with_suffix(".tmp")
        _write_and_fsync_text(tmp, json.dumps({"counter": nxt, "chain_head_hash": new_chain_head}, sort_keys=True))
        os.replace(tmp, self.nv_path)
        return nxt, new_chain_head


# ---------------------------------------------------------------------------
# Multi-Process BFT Replica Server (SQLite WAL + Ed25519 + Simulated NV Counter)
# ---------------------------------------------------------------------------

class BftReplicaStorage:
    """Durable single BFT replica state with Ed25519 identity and optional simulated monotonic counter."""

    def __init__(
        self,
        *,
        cluster_id: str,
        config_epoch: int,
        replica_id: int,
        data_dir: Path,
        seed_hex: str,
        nv_counter_path: Path | None,
        byzantine_equivocate: bool = False,
    ) -> None:
        self.cluster_id = cluster_id
        self.config_epoch = config_epoch
        self.replica_id = replica_id
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.seed32 = bytes.fromhex(seed_hex)
        self.pubkey_hex = ed25519_public_key_hex(self.seed32)
        self.byzantine_equivocate = byzantine_equivocate
        self.nv_counter = SimulatedMonotonicCounterBackend(nv_counter_path) if nv_counter_path else None

        self.db_path = self.data_dir / "bft_replica.sqlite"
        self.journal_path = self.data_dir / "bft_wal_journal.jsonl"
        self.staging_path = self.data_dir / "bft_staging.tmp"
        self.torn_staging_recovered = False
        if self.staging_path.exists():
            self.staging_path.unlink()
            self.torn_staging_recovered = True

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reservations (
                reservation_id TEXT PRIMARY KEY,
                policy_digest TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                raw_payload_hex TEXT NOT NULL,
                monotonic_counter INTEGER NOT NULL,
                entry_hash TEXT NOT NULL,
                signature_hex TEXT NOT NULL
            )
            """
        )
        self._conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('counter', '0')")
        self._conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('chain_head', ?)", (GENESIS_CHAIN_HASH,))
        self._conn.commit()

        self.rollback_detected_on_boot = False
        self.rollback_detail = ""
        if self.nv_counter is not None:
            db_c, db_head = self._meta()
            nv_c, nv_head = self.nv_counter.read()
            if db_c != nv_c or db_head != nv_head:
                self.rollback_detected_on_boot = True
                self.rollback_detail = f"disk_counter={db_c} != nv_counter={nv_c} or head_mismatch"

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _meta(self) -> tuple[int, str]:
        rows = dict(self._conn.execute("SELECT k, v FROM meta").fetchall())
        return int(rows["counter"]), str(rows["chain_head"])

    def _sign_vote(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        payload_sha256: str,
        monotonic_counter: int,
        entry_hash: str,
    ) -> dict:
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
        sig = ed25519_sign_hex(self.seed32, msg)
        return {
            "cluster_id": self.cluster_id,
            "config_epoch": self.config_epoch,
            "replica_id": self.replica_id,
            "pubkey_hex": self.pubkey_hex,
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": payload_sha256,
            "monotonic_counter": monotonic_counter,
            "entry_hash": entry_hash,
            "signature_hex": sig,
        }

    def inspect(self) -> dict:
        with self._lock:
            db_c, db_head = self._meta()
            nv_info = None
            if self.nv_counter is not None:
                nv_c, nv_head = self.nv_counter.read()
                nv_info = {
                    "backend_kind": self.nv_counter.backend_kind,
                    "provides_physical_hardware_assurance": False,
                    "nv_counter": nv_c,
                    "nv_chain_head": nv_head,
                }
            rows = self._conn.execute(
                "SELECT reservation_id, policy_digest, payload_sha256, monotonic_counter, entry_hash "
                "FROM reservations ORDER BY monotonic_counter"
            ).fetchall()
            return {
                "ok": True,
                "replica_id": self.replica_id,
                "pid": os.getpid(),
                "config_epoch": self.config_epoch,
                "pubkey_hex": self.pubkey_hex,
                "byzantine_equivocate": self.byzantine_equivocate,
                "db_counter": db_c,
                "db_chain_head": db_head,
                "nv_counter_info": nv_info,
                "rollback_detected_on_boot": self.rollback_detected_on_boot,
                "rollback_detail": self.rollback_detail,
                "torn_staging_recovered": self.torn_staging_recovered,
                "reservation_count": len(rows),
            }

    def reserve(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        raw_payload_hex: str,
    ) -> dict:
        with self._lock:
            if self.rollback_detected_on_boot and not self.byzantine_equivocate:
                return {
                    "ok": False,
                    "status": "rollback_locked",
                    "reason": "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER",
                    "replica_id": self.replica_id,
                    "detail": self.rollback_detail,
                }
            raw_bytes = bytes.fromhex(raw_payload_hex)
            pay_sha = hashlib.sha256(raw_bytes).hexdigest()
            row = self._conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, monotonic_counter, entry_hash, signature_hex "
                "FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is not None:
                if row[0] == policy_digest and row[1] == pay_sha:
                    return {
                        "ok": True,
                        "status": "idempotent_replay",
                        "vote": {
                            "cluster_id": self.cluster_id,
                            "config_epoch": self.config_epoch,
                            "replica_id": self.replica_id,
                            "pubkey_hex": self.pubkey_hex,
                            "reservation_id": reservation_id,
                            "policy_digest": row[0],
                            "payload_sha256": row[1],
                            "monotonic_counter": row[3],
                            "entry_hash": row[4],
                            "signature_hex": row[5],
                        },
                    }
                if self.byzantine_equivocate:
                    # Controlled Byzantine fault injection: equivocate and sign conflicting payload!
                    db_c, db_head = self._meta()
                    fake_c = db_c + 100
                    fake_eh = hashlib.sha256(
                        f"byz-equiv|{db_head}|{reservation_id}|{policy_digest}|{pay_sha}".encode()
                    ).hexdigest()
                    vote = self._sign_vote(
                        reservation_id=reservation_id,
                        policy_digest=policy_digest,
                        payload_sha256=pay_sha,
                        monotonic_counter=fake_c,
                        entry_hash=fake_eh,
                    )
                    return {"ok": True, "status": "byzantine_equivocated", "vote": vote}
                return {
                    "ok": False,
                    "status": "conflict",
                    "reason": "honest_replica_refused_conflicting_reservation",
                    "replica_id": self.replica_id,
                    "existing_policy_digest": row[0],
                    "existing_payload_sha256": row[1],
                }

            db_c, db_head = self._meta()
            # Also check live monotonic counter before writing
            if self.nv_counter is not None and not self.byzantine_equivocate:
                nv_c, nv_head = self.nv_counter.read()
                if db_c != nv_c or db_head != nv_head:
                    self.rollback_detected_on_boot = True
                    return {
                        "ok": False,
                        "status": "rollback_locked",
                        "reason": "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER",
                        "replica_id": self.replica_id,
                    }

            nxt_c = db_c + 1
            entry_hash = hashlib.sha256(
                f"{db_head}|{self.config_epoch}|{nxt_c}|{reservation_id}|{policy_digest}|{pay_sha}".encode()
            ).hexdigest()
            vote = self._sign_vote(
                reservation_id=reservation_id,
                policy_digest=policy_digest,
                payload_sha256=pay_sha,
                monotonic_counter=nxt_c,
                entry_hash=entry_hash,
            )

            # Atomic staged write + fsync
            rec_line = json.dumps(
                {
                    "counter": nxt_c,
                    "reservation_id": reservation_id,
                    "policy_digest": policy_digest,
                    "payload_sha256": pay_sha,
                    "entry_hash": entry_hash,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            _write_and_fsync_text(self.staging_path, rec_line + "\n")
            if self.nv_counter is not None:
                self.nv_counter.advance(db_c, entry_hash)

            self._conn.execute(
                """
                INSERT INTO reservations (
                    reservation_id, policy_digest, payload_sha256, raw_payload_hex,
                    monotonic_counter, entry_hash, signature_hex
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    reservation_id,
                    policy_digest,
                    pay_sha,
                    raw_payload_hex,
                    nxt_c,
                    entry_hash,
                    vote["signature_hex"],
                ),
            )
            self._conn.execute("UPDATE meta SET v = ? WHERE k = 'counter'", (str(nxt_c),))
            self._conn.execute("UPDATE meta SET v = ? WHERE k = 'chain_head'", (entry_hash,))
            self._conn.commit()
            with self.journal_path.open("a", encoding="utf-8", newline="\n") as jf:
                jf.write(rec_line + "\n")
                jf.flush()
                os.fsync(jf.fileno())
            self.staging_path.unlink(missing_ok=True)
            return {"ok": True, "status": "reserved", "vote": vote}

    def fetch_exact(self, reservation_id: str) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, monotonic_counter, entry_hash, signature_hex "
                "FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                return {"ok": True, "found": False, "replica_id": self.replica_id}
            return {
                "ok": True,
                "found": True,
                "replica_id": self.replica_id,
                "policy_digest": row[0],
                "payload_sha256": row[1],
                "raw_payload_hex": row[2],
                "vote": {
                    "cluster_id": self.cluster_id,
                    "config_epoch": self.config_epoch,
                    "replica_id": self.replica_id,
                    "pubkey_hex": self.pubkey_hex,
                    "reservation_id": reservation_id,
                    "policy_digest": row[0],
                    "payload_sha256": row[1],
                    "monotonic_counter": row[3],
                    "entry_hash": row[4],
                    "signature_hex": row[5],
                },
            }

    def sign_handover(
        self,
        *,
        new_epoch: int,
        new_n: int,
        new_q: int,
        new_f: int,
        new_membership_digest: str,
        state_root_digest: str,
    ) -> dict:
        with self._lock:
            msg = handover_signing_bytes(
                cluster_id=self.cluster_id,
                old_epoch=self.config_epoch,
                new_epoch=new_epoch,
                new_n=new_n,
                new_q=new_q,
                new_f=new_f,
                new_membership_digest=new_membership_digest,
                state_root_digest=state_root_digest,
            )
            return {
                "ok": True,
                "replica_id": self.replica_id,
                "signature_hex": ed25519_sign_hex(self.seed32, msg),
            }


def _serve_bft_replica_forever(
    *,
    cluster_id: str,
    config_epoch: int,
    replica_id: int,
    data_dir: Path,
    seed_hex: str,
    nv_counter_path: Path | None,
    port_file: Path,
    byzantine_equivocate: bool,
) -> None:
    storage = BftReplicaStorage(
        cluster_id=cluster_id,
        config_epoch=config_epoch,
        replica_id=replica_id,
        data_dir=data_dir,
        seed_hex=seed_hex,
        nv_counter_path=nv_counter_path,
        byzantine_equivocate=byzantine_equivocate,
    )
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(32)
    srv.settimeout(0.5)
    _write_and_fsync_text(port_file, json.dumps({"port": port, "pid": os.getpid(), "pubkey_hex": storage.pubkey_hex}))

    running = True
    try:
        while running:
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(5.0)
                buf = b""
                oversized = False
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > _MAX_TCP_LINE_BYTES:
                        oversized = True
                        break
                if oversized:
                    conn.sendall(
                        (json.dumps({"ok": False, "error": "request_too_large"}, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    )
                    continue
                if not buf:
                    continue
                try:
                    req = json.loads(buf.decode("utf-8").strip())
                    op = req.get("op")
                    if op == "ping":
                        resp = {"ok": True, "pid": os.getpid(), "replica_id": replica_id}
                    elif op == "inspect":
                        resp = storage.inspect()
                    elif op == "reserve":
                        resp = storage.reserve(
                            reservation_id=str(req["reservation_id"]),
                            policy_digest=str(req["policy_digest"]),
                            raw_payload_hex=str(req["raw_payload_hex"]),
                        )
                    elif op == "fetch_exact":
                        resp = storage.fetch_exact(str(req["reservation_id"]))
                    elif op == "set_byzantine":
                        storage.byzantine_equivocate = bool(req["enabled"])
                        resp = {"ok": True, "replica_id": replica_id, "byzantine_equivocate": storage.byzantine_equivocate}
                    elif op == "sign_handover":
                        resp = storage.sign_handover(
                            new_epoch=int(req["new_epoch"]),
                            new_n=int(req["new_n"]),
                            new_q=int(req["new_q"]),
                            new_f=int(req["new_f"]),
                            new_membership_digest=str(req["new_membership_digest"]),
                            state_root_digest=str(req["state_root_digest"]),
                        )
                    elif op == "shutdown":
                        resp = {"ok": True, "status": "shutting_down"}
                        running = False
                    else:
                        resp = {"ok": False, "error": f"unknown_op:{op}"}
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                conn.sendall((json.dumps(resp, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
    finally:
        srv.close()
        storage.close()


def _rpc(port: int, payload: dict, timeout: float = 5.0) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > _MAX_TCP_LINE_BYTES:
                raise ValueError("rpc_response_too_large")
        return json.loads(buf.decode("utf-8").strip())


class MultiProcessBftCluster:
    """Isolated multi-process loopback TCP BFT disclosure cluster (`N=4,Q=3` or `N=7,Q=5`)."""

    def __init__(
        self,
        root_dir: Path,
        *,
        cluster_id: str,
        config_epoch: int,
        n_replicas: int,
        quorum_size: int,
        f_byzantine: int,
        use_simulated_nv_counter: bool = True,
    ) -> None:
        if not (2 * quorum_size > n_replicas + f_byzantine and quorum_size <= n_replicas - f_byzantine):
            raise ValueError(f"Invalid BFT parameters N={n_replicas}, Q={quorum_size}, f={f_byzantine}")
        self.root_dir = root_dir
        self.cluster_id = cluster_id
        self.config_epoch = config_epoch
        self.n = n_replicas
        self.q = quorum_size
        self.f = f_byzantine
        self.use_simulated_nv_counter = use_simulated_nv_counter

        self.seeds_hex = {
            r: hashlib.sha256(f"espressovm13-bft-seed|{cluster_id}|e{config_epoch}|r{r}".encode()).hexdigest()
            for r in range(n_replicas)
        }
        self.pubkeys_by_id = {
            str(r): ed25519_public_key_hex(bytes.fromhex(self.seeds_hex[r])) for r in range(n_replicas)
        }
        self.procs: dict[int, subprocess.Popen] = {}
        self.ports: dict[int, int] = {}
        self.pids: dict[int, int] = {}
        self.env = os.environ.copy()
        src_dir = str(Path(__file__).resolve().parents[1])
        self.env["PYTHONPATH"] = src_dir + (os.pathsep + self.env["PYTHONPATH"] if self.env.get("PYTHONPATH") else "")

    def replica_dir(self, r: int) -> Path:
        return self.root_dir / f"epoch_{self.config_epoch}_replica_{r}"

    def nv_path(self, r: int) -> Path:
        return self.root_dir / "simulated_nv_counters" / f"epoch_{self.config_epoch}_nv_{r}.json"

    def start_replica(self, r: int, *, byzantine_equivocate: bool = False) -> int:
        rdir = self.replica_dir(r)
        rdir.mkdir(parents=True, exist_ok=True)
        port_file = rdir / "port.json"
        port_file.unlink(missing_ok=True)
        cmd = [
            sys.executable,
            "-m",
            "espressovm.bft_disclosure",
            "--serve-replica",
            "--cluster-id",
            self.cluster_id,
            "--epoch",
            str(self.config_epoch),
            "--replica-id",
            str(r),
            "--data-dir",
            str(rdir),
            "--port-file",
            str(port_file),
        ]
        if self.use_simulated_nv_counter:
            cmd += ["--nv-counter", str(self.nv_path(r))]
        if byzantine_equivocate:
            cmd.append("--byzantine-equivocate")
        child_env = self.env.copy()
        child_env["ESPRESSOVM_BFT_REPLICA_SEED_HEX"] = self.seeds_hex[r]
        proc = subprocess.Popen(cmd, env=child_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs[r] = proc
        for _ in range(120):
            if port_file.exists():
                try:
                    info = json.loads(port_file.read_text(encoding="utf-8"))
                    port = int(info["port"])
                    pong = _rpc(port, {"op": "ping"}, timeout=3.0)
                    if pong.get("ok"):
                        self.ports[r] = port
                        self.pids[r] = int(info["pid"])
                        return self.pids[r]
                except Exception:
                    pass
            time.sleep(0.05)
        raise RuntimeError(f"BFT replica {r} failed to start")

    def start_all(self) -> dict[int, int]:
        for r in range(self.n):
            self.start_replica(r)
        return dict(self.pids)

    def kill_replica_hard(self, r: int) -> None:
        proc = self.procs.pop(r, None)
        self.ports.pop(r, None)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    def stop_all(self) -> None:
        for r in list(self.procs.keys()):
            port = self.ports.get(r)
            if port is not None:
                try:
                    _rpc(port, {"op": "shutdown"}, timeout=1.5)
                except Exception:
                    pass
            proc = self.procs.pop(r, None)
            self.ports.pop(r, None)
            if proc is not None:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)

    def reserve_bft_quorum(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        raw_payload: bytes,
        reachable_replicas: list[int] | None = None,
    ) -> dict:
        targets = reachable_replicas if reachable_replicas is not None else list(range(self.n))
        raw_hex = raw_payload.hex()
        pay_sha = hashlib.sha256(raw_payload).hexdigest()
        votes: list[dict] = []
        rejections: list[dict] = []
        unreachable: list[int] = []
        for r in targets:
            port = self.ports.get(r)
            if port is None:
                unreachable.append(r)
                continue
            try:
                res = _rpc(
                    port,
                    {
                        "op": "reserve",
                        "reservation_id": reservation_id,
                        "policy_digest": policy_digest,
                        "raw_payload_hex": raw_hex,
                    },
                    timeout=5.0,
                )
            except Exception:
                unreachable.append(r)
                continue
            if res.get("ok") and isinstance(res.get("vote"), dict):
                v = res["vote"]
                pk = self.pubkeys_by_id.get(str(r))
                mc = v.get("monotonic_counter")
                eh = v.get("entry_hash")
                sig_hex = v.get("signature_hex")
                if (
                    pk
                    and v.get("replica_id") == r
                    and _is_exact_int(v.get("replica_id"))
                    and v.get("cluster_id") == self.cluster_id
                    and v.get("config_epoch") == self.config_epoch
                    and _is_exact_int(v.get("config_epoch"))
                    and v.get("reservation_id") == reservation_id
                    and v.get("policy_digest") == policy_digest
                    and v.get("payload_sha256") == pay_sha
                    and _is_exact_int(mc)
                    and mc >= 0
                    and isinstance(eh, str)
                    and "|" not in eh
                    and isinstance(sig_hex, str)
                    and ed25519_verify_hex(
                        pk,
                        replica_vote_signing_bytes(
                            cluster_id=self.cluster_id,
                            config_epoch=self.config_epoch,
                            replica_id=r,
                            reservation_id=reservation_id,
                            policy_digest=policy_digest,
                            payload_sha256=pay_sha,
                            monotonic_counter=mc,
                            entry_hash=eh,
                        ),
                        sig_hex,
                    )
                ):
                    votes.append(v)
                else:
                    rejections.append({"ok": False, "replica_id": r, "reason": "invalid_or_mismatched_vote"})
            else:
                rejections.append(res)

        if len(votes) < self.q:
            reason = "conflict_or_rollback_rejected_by_honest_quorum" if rejections else "quorum_unavailable"
            return {
                "committed": False,
                "reason": reason,
                "votes_collected": len(votes),
                "quorum_required": self.q,
                "votes": votes,
                "rejections": rejections,
                "unreachable": unreachable,
            }

        selected_votes = votes[: self.q]
        cert = {
            "schema": "espressovm-bft-reservation-cert-v1",
            "cluster_id": self.cluster_id,
            "config_epoch": self.config_epoch,
            "n": self.n,
            "q": self.q,
            "f": self.f,
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": pay_sha,
            "reservation_digest": canonical_reservation_digest(
                cluster_id=self.cluster_id,
                config_epoch=self.config_epoch,
                reservation_id=reservation_id,
                policy_digest=policy_digest,
                payload_sha256=pay_sha,
            ),
            "votes": selected_votes,
        }
        verified, errs = verify_bft_reservation_certificate(
            cert,
            pubkeys_by_id=self.pubkeys_by_id,
            expected_n=self.n,
            expected_q=self.q,
            expected_f=self.f,
        )
        return {
            "committed": verified,
            "certificate_verified": verified,
            "verification_errors": errs,
            "certificate": cert,
            "votes_collected": len(votes),
            "all_votes": votes,
            "rejections": rejections,
            "unreachable": unreachable,
        }

    def recover_exact_bytes(self, reservation_id: str, reachable_replicas: list[int] | None = None) -> dict:
        targets = reachable_replicas if reachable_replicas is not None else list(range(self.n))
        by_payload: dict[str, list[dict]] = {}
        raw_by_sha: dict[str, str] = {}
        seen_replicas: set[int] = set()
        for r in targets:
            if not _is_exact_int(r) or r < 0 or r >= self.n or r in seen_replicas:
                continue
            port = self.ports.get(r)
            if port is None:
                continue
            try:
                res = _rpc(port, {"op": "fetch_exact", "reservation_id": reservation_id}, timeout=5.0)
            except Exception:
                continue
            if not (isinstance(res, dict) and res.get("ok") and res.get("found")):
                continue
            sha = res.get("payload_sha256")
            raw_hex = res.get("raw_payload_hex")
            vote = res.get("vote")
            if (
                not _is_strict_hex(sha, 32)
                or not _is_strict_hex(raw_hex)
                or not isinstance(vote, dict)
            ):
                continue
            raw_bytes = bytes.fromhex(raw_hex)
            computed_sha = hashlib.sha256(raw_bytes).hexdigest()
            if not hmac.compare_digest(computed_sha, sha.lower()):
                continue
            v_rid = vote.get("replica_id")
            v_cid = vote.get("cluster_id")
            v_ep = vote.get("config_epoch")
            v_res = vote.get("reservation_id")
            v_pol = vote.get("policy_digest")
            v_sha = vote.get("payload_sha256")
            v_mc = vote.get("monotonic_counter")
            v_eh = vote.get("entry_hash")
            v_sig = vote.get("signature_hex")
            pk = self.pubkeys_by_id.get(str(r))
            if (
                not pk
                or not _is_exact_int(v_rid)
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
                or not isinstance(v_sig, str)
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
            if not ed25519_verify_hex(pk, msg, v_sig):
                continue
            seen_replicas.add(r)
            by_payload.setdefault(sha, []).append(vote)
            raw_by_sha.setdefault(sha, raw_bytes.hex())
        # Exact-byte BFT recovery requires >= f + 1 honest-matching votes (or full Q votes)
        min_honest_match = self.f + 1
        matching = [(sha, vs) for sha, vs in by_payload.items() if len(vs) >= min_honest_match]
        if len(matching) != 1:
            return {"recovered": False, "candidates": {k: len(v) for k, v in by_payload.items()}}
        sha, vs = matching[0]
        return {
            "recovered": True,
            "payload_sha256": sha,
            "raw_payload_hex": raw_by_sha[sha],
            "matching_replicas": sorted(v["replica_id"] for v in vs),
            "honest_support_count": len(vs),
            "threshold_f_plus_1": min_honest_match,
        }


# ---------------------------------------------------------------------------
# Full Workstream B Audit Runner (`N=4/Q=3`, `N=7/Q=5`, Reconfiguration, Neg Controls)
# ---------------------------------------------------------------------------

def run_bft_disclosure_service_audit() -> dict:
    """Execute complete EspressoVM-13 Workstream B isolated multi-process BFT audit."""
    rfc_ok = verify_ed25519_rfc8032_vector()
    if not rfc_ok:
        raise RuntimeError("Ed25519 RFC 8032 self-test failed")

    hw_probe = probe_hardware_monotonic_counter()
    tmp_root = Path(tempfile.mkdtemp(prefix="espressovm13_bft_audit_"))

    try:
        # ---- CONFIGURATION 1: N=4, Q=3, f=1 ----
        c4 = MultiProcessBftCluster(
            tmp_root / "c4",
            cluster_id="espressovm13-bft-demo",
            config_epoch=1,
            n_replicas=4,
            quorum_size=3,
            f_byzantine=1,
            use_simulated_nv_counter=True,
        )
        pids4 = c4.start_all()
        pol1 = hashlib.sha256(b"espressovm13-mock-policy-001").hexdigest()
        pay1 = b"SYNTHETIC_MOCK_RESERVATION_PAYLOAD_S1_EXACT_BYTES_0001"
        pay2_conflict = b"SYNTHETIC_MOCK_RESERVATION_PAYLOAD_S2_CONFLICT_0002"

        # 1a. Live N=4, Q=3 commit + independent public-key verification + tamper rejection
        r4_commit = c4.reserve_bft_quorum(reservation_id="mock-claim-001", policy_digest=pol1, raw_payload=pay1)
        cert4 = r4_commit["certificate"]
        # Tampered policy digest must fail independent public-key verification
        bad_pol_cert = json.loads(json.dumps(cert4))
        bad_pol_cert["policy_digest"] = "ff" * 32
        bad_pol_ok, _ = verify_bft_reservation_certificate(
            bad_pol_cert, pubkeys_by_id=c4.pubkeys_by_id, expected_n=4, expected_q=3, expected_f=1
        )
        # Duplicate vote forgery must fail independent verification
        dup_cert = json.loads(json.dumps(cert4))
        dup_cert["votes"][1] = dup_cert["votes"][0]
        dup_ok, _ = verify_bft_reservation_certificate(
            dup_cert, pubkeys_by_id=c4.pubkeys_by_id, expected_n=4, expected_q=3, expected_f=1
        )

        # Save snapshot of replica 1's SQLite disk BEFORE a second commit (for simulated NV rollback test)
        r1_snap_dir = tmp_root / "r1_disk_snapshot"
        # Commit 10 synthetic mock reservations first for latency benchmark
        lat4_ms: list[float] = []
        for idx in range(10):
            t0 = time.perf_counter()
            rb = c4.reserve_bft_quorum(
                reservation_id=f"bench4-{idx:02d}",
                policy_digest=pol1,
                raw_payload=f"MOCK_BENCH4_PAYLOAD_{idx:02d}".encode(),
            )
            if not rb["committed"]:
                raise RuntimeError(f"N=4 bench commit {idx} failed: {rb}")
            lat4_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))
        lat4_sorted = sorted(lat4_ms)

        # Snapshot replica 1's SQLite directory right BEFORE reserving mock-claim-rb
        c4.kill_replica_hard(1)
        shutil.copytree(c4.replica_dir(1), r1_snap_dir)
        c4.start_replica(1)
        r4_pre_rb = c4.reserve_bft_quorum(
            reservation_id="mock-claim-rb",
            policy_digest=pol1,
            raw_payload=b"MOCK_PRE_ROLLBACK_PAYLOAD_A",
        )

        # 1b. Live f=1 hard SIGKILL crash + availability + exact-byte recovery + restart
        old_pid0 = pids4[0]
        c4.kill_replica_hard(0)
        r4_rec_after_crash = c4.recover_exact_bytes("mock-claim-001", reachable_replicas=[1, 2, 3])
        r4_avail_after_f1_crash = c4.reserve_bft_quorum(
            reservation_id="mock-claim-under-f1-crash",
            policy_digest=pol1,
            raw_payload=b"MOCK_PAYLOAD_DURING_F1_CRASH",
            reachable_replicas=[1, 2, 3],
        )
        new_pid0 = c4.start_replica(0)

        # 1c. Live 2-of-4 partition ([2, 3] only -> < Q=3): unavailable, consistency preserved
        r4_part_unavail = c4.reserve_bft_quorum(
            reservation_id="mock-claim-partitioned",
            policy_digest=pol1,
            raw_payload=b"MOCK_PARTITIONED_PAYLOAD",
            reachable_replicas=[2, 3],
        )

        # 1d. Live f=1 Byzantine equivocation attack on replica 1 (cannot form conflicting Q=3 cert!)
        _rpc(c4.ports[1], {"op": "set_byzantine", "enabled": True})
        r4_equiv_attempt = c4.reserve_bft_quorum(
            reservation_id="mock-claim-001",
            policy_digest=pol1,
            raw_payload=pay2_conflict,
            reachable_replicas=[1, 2, 3],
        )
        # Extract cryptographic fraud proof (replica 1 signed BOTH pay1 and pay2_conflict!)
        vote1_orig = next(v for v in r4_commit["all_votes"] if v["replica_id"] == 1)
        vote1_byz = next(v for v in r4_equiv_attempt["votes"] if v["replica_id"] == 1)
        fraud_proof = {"vote_1": vote1_orig, "vote_2": vote1_byz}
        fraud_proof_verified = verify_equivocation_fraud_proof(fraud_proof, pubkeys_by_id=c4.pubkeys_by_id)
        _rpc(c4.ports[1], {"op": "set_byzantine", "enabled": False})

        # 1e. Live simulated monotonic-counter disk rollback detection on replica 1
        c4.kill_replica_hard(1)
        shutil.rmtree(c4.replica_dir(1))
        shutil.copytree(r1_snap_dir, c4.replica_dir(1))
        # Note: simulated_nv_counters/epoch_1_nv_1.json was NOT rolled back!
        c4.start_replica(1)
        r1_inspect = _rpc(c4.ports[1], {"op": "inspect"})
        r1_after_rb_try = _rpc(
            c4.ports[1],
            {
                "op": "reserve",
                "reservation_id": "mock-claim-rb",
                "policy_digest": pol1,
                "raw_payload_hex": b"MOCK_CONFLICT_AFTER_DISK_ROLLBACK".hex(),
            },
        )

        # 1f. Negative control: 2 > f=1 Byzantine equivocators break N=4, Q=3!
        c4_neg = MultiProcessBftCluster(
            tmp_root / "c4_neg",
            cluster_id="espressovm13-bft-neg-2byz",
            config_epoch=1,
            n_replicas=4,
            quorum_size=3,
            f_byzantine=1,
            use_simulated_nv_counter=False,
        )
        c4_neg.start_all()
        neg_s1 = c4_neg.reserve_bft_quorum(
            reservation_id="neg-2byz-claim", policy_digest=pol1, raw_payload=pay1, reachable_replicas=[0, 1, 2]
        )
        _rpc(c4_neg.ports[1], {"op": "set_byzantine", "enabled": True})
        _rpc(c4_neg.ports[2], {"op": "set_byzantine", "enabled": True})
        neg_s2 = c4_neg.reserve_bft_quorum(
            reservation_id="neg-2byz-claim", policy_digest=pol1, raw_payload=pay2_conflict, reachable_replicas=[1, 2, 3]
        )
        c4_neg.stop_all()

        # ---- CONFIGURATION 2: N=7, Q=5, f=2 + LIVE EPOCH HANDOVER (Epoch 1 N=4 -> Epoch 2 N=7) ----
        c7 = MultiProcessBftCluster(
            tmp_root / "c7",
            cluster_id="espressovm13-bft-demo",
            config_epoch=2,
            n_replicas=7,
            quorum_size=5,
            f_byzantine=2,
            use_simulated_nv_counter=True,
        )
        pids7 = c7.start_all()

        # Produce independently verifiable Epoch 1 -> Epoch 2 Handover Certificate signed by Q_old=3 honest replicas ([0, 2, 3])
        new_mem_dig = membership_digest(c7.pubkeys_by_id, 7, 5, 2)
        state_root_dig = hashlib.sha256(
            json.dumps(
                {
                    "reservation_id": "mock-claim-001",
                    "policy_digest": pol1,
                    "payload_sha256": hashlib.sha256(pay1).hexdigest(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        handover_sigs = []
        for r in (0, 2, 3):
            hs = _rpc(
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
            "schema": "espressovm-bft-handover-cert-v1",
            "cluster_id": "espressovm13-bft-demo",
            "old_epoch": 1,
            "new_epoch": 2,
            "new_n": 7,
            "new_q": 5,
            "new_f": 2,
            "new_membership_digest": new_mem_dig,
            "state_root_digest": state_root_dig,
            "signatures": handover_sigs,
        }
        handover_verified, handover_errs = verify_handover_certificate(
            handover_cert, old_pubkeys_by_id=c4.pubkeys_by_id, old_n=4, old_q=3
        )
        # Import certified Epoch-1 reservation exact bytes into Epoch 2 (N=7, Q=5)
        e2_import = c7.reserve_bft_quorum(reservation_id="mock-claim-001", policy_digest=pol1, raw_payload=pay1)
        # Verify conflicting spend rejected in Epoch 2
        e2_conflict_rejected = c7.reserve_bft_quorum(
            reservation_id="mock-claim-001", policy_digest=pol1, raw_payload=pay2_conflict
        )
        # Benchmark 10 commits on N=7, Q=5
        lat7_ms: list[float] = []
        for idx in range(10):
            t0 = time.perf_counter()
            rb = c7.reserve_bft_quorum(
                reservation_id=f"bench7-{idx:02d}",
                policy_digest=pol1,
                raw_payload=f"MOCK_BENCH7_PAYLOAD_{idx:02d}".encode(),
            )
            if not rb["committed"]:
                raise RuntimeError(f"N=7 bench commit {idx} failed: {rb}")
            lat7_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))
        lat7_sorted = sorted(lat7_ms)

        # Simultaneous f=2 hard SIGKILL crashes on N=7, Q=5 (kill replicas 0 and 1 -> 5 surviving >= Q=5)
        c7.kill_replica_hard(0)
        c7.kill_replica_hard(1)
        r7_avail_after_f2_crash = c7.reserve_bft_quorum(
            reservation_id="mock-claim-under-f2-crash",
            policy_digest=pol1,
            raw_payload=b"MOCK_PAYLOAD_DURING_F2_CRASH",
            reachable_replicas=[2, 3, 4, 5, 6],
        )
        r7_exact_recovery_after_f2 = c7.recover_exact_bytes("mock-claim-001", reachable_replicas=[2, 3, 4, 5, 6])

        # Simultaneous f=2 Byzantine equivocators on surviving replicas (restart 0, 1; turn 0 & 1 Byzantine)
        c7.start_replica(0)
        c7.start_replica(1)
        _rpc(c7.ports[0], {"op": "set_byzantine", "enabled": True})
        _rpc(c7.ports[1], {"op": "set_byzantine", "enabled": True})
        r7_f2_equiv_blocked = c7.reserve_bft_quorum(
            reservation_id="mock-claim-001",
            policy_digest=pol1,
            raw_payload=pay2_conflict,
        )
        _rpc(c7.ports[0], {"op": "set_byzantine", "enabled": False})
        _rpc(c7.ports[1], {"op": "set_byzantine", "enabled": False})

        # 3 > f=2 faults unavailable (only [3, 4, 5, 6] reachable -> 4 < Q=5)
        r7_3faults_unavail = c7.reserve_bft_quorum(
            reservation_id="mock-claim-3faults",
            policy_digest=pol1,
            raw_payload=b"MOCK_3FAULTS_PAYLOAD",
            reachable_replicas=[3, 4, 5, 6],
        )

        c4.stop_all()
        c7.stop_all()

        return {
            "schema": "espressovm-bft-disclosure-audit-v1",
            "tranche": "EspressoVM-13",
            "mock_payloads_only": True,
            "ed25519_rfc8032_self_test_passed": rfc_ok,
            "hardware_monotonic_counter_probe": hw_probe,
            "quorum_configurations_verified": {
                "N4_Q3_f1": {
                    "N": 4,
                    "Q": 3,
                    "f": 1,
                    "bft_intersection_holds_2Q_gt_N_plus_f": (2 * 3 > 4 + 1),
                    "bft_availability_holds_Q_le_N_minus_f": (3 <= 4 - 1),
                    "distinct_os_pids": len(set(pids4.values())),
                    "pubkeys_by_id": c4.pubkeys_by_id,
                    "sample_verifiable_certificate": cert4,
                    "certificate_independently_verified": r4_commit["certificate_verified"],
                    "tampered_policy_rejected": not bad_pol_ok,
                    "duplicate_vote_rejected": not dup_ok,
                    "survives_f1_sigkill_crash_availability": r4_avail_after_f1_crash["committed"],
                    "exact_byte_recovery_after_f1_crash": (
                        r4_rec_after_crash["recovered"]
                        and r4_rec_after_crash["raw_payload_hex"] == pay1.hex()
                    ),
                    "restarted_replica_new_pid": (new_pid0 != old_pid0),
                    "unavailable_under_2_faults_preserving_safety": (not r4_part_unavail["committed"]),
                    "f1_byzantine_equivocation_blocked": (not r4_equiv_attempt["committed"]),
                    "f1_equivocation_fraud_proof": fraud_proof,
                    "f1_equivocation_fraud_proof_verified": fraud_proof_verified,
                    "simulated_nv_counter_detected_disk_rollback": (
                        r1_inspect["rollback_detected_on_boot"]
                        and (not r1_after_rb_try["ok"])
                        and r1_after_rb_try.get("reason") == "ROLLBACK_DETECTED_BY_SIMULATED_MONOTONIC_COUNTER"
                    ),
                    "pre_rollback_commit_ok": r4_pre_rb["committed"],
                    "negative_control_2_byzantine_breaks_n4_q3": (
                        neg_s1["committed"] and neg_s2["committed"]
                        and neg_s1["certificate"]["payload_sha256"] != neg_s2["certificate"]["payload_sha256"]
                    ),
                    "latency_10_commits_ms": {
                        "min_ms": lat4_sorted[0],
                        "median_ms": round(0.5 * (lat4_sorted[4] + lat4_sorted[5]), 2),
                        "max_ms": lat4_sorted[-1],
                    },
                },
                "N7_Q5_f2": {
                    "N": 7,
                    "Q": 5,
                    "f": 2,
                    "bft_intersection_holds_2Q_gt_N_plus_f": (2 * 5 > 7 + 2),
                    "bft_availability_holds_Q_le_N_minus_f": (5 <= 7 - 2),
                    "distinct_os_pids": len(set(pids7.values())),
                    "pubkeys_by_id": c7.pubkeys_by_id,
                    "sample_verifiable_certificate": e2_import["certificate"],
                    "certificate_independently_verified": e2_import["certificate_verified"],
                    "survives_f2_simultaneous_sigkill_crashes": r7_avail_after_f2_crash["committed"],
                    "exact_byte_recovery_after_f2_crashes": (
                        r7_exact_recovery_after_f2["recovered"]
                        and r7_exact_recovery_after_f2["raw_payload_hex"] == pay1.hex()
                    ),
                    "f2_simultaneous_byzantine_equivocation_blocked": (not r7_f2_equiv_blocked["committed"]),
                    "unavailable_under_3_faults_preserving_safety": (not r7_3faults_unavail["committed"]),
                    "latency_10_commits_ms": {
                        "min_ms": lat7_sorted[0],
                        "median_ms": round(0.5 * (lat7_sorted[4] + lat7_sorted[5]), 2),
                        "max_ms": lat7_sorted[-1],
                    },
                },
            },
            "membership_reconfiguration_epoch1_to_epoch2": {
                "old_config": {"epoch": 1, "N": 4, "Q": 3, "f": 1},
                "new_config": {"epoch": 2, "N": 7, "Q": 5, "f": 2},
                "handover_certificate": handover_cert,
                "handover_certificate_independently_verified": handover_verified,
                "handover_errors": handover_errs,
                "epoch2_exact_byte_import_committed": e2_import["committed"],
                "epoch2_conflicting_spend_rejected": (not e2_conflict_rejected["committed"]),
            },
            "three_way_evidence_separation": {
                "abstract_bft_quorum_arithmetic": {
                    "lean_module": "lean/EspressoVM/ByzantineDisclosure.lean",
                    "proved_conditions": ["2*Q > N + f (bft_quorum_intersection_honest)", "Q <= N - f (bft_availability_under_f_faults)"],
                    "sufficient_for_complete_bft_security": False,
                    "note": "Quorum arithmetic guarantees single-shot safety ONLY given <= f Byzantine faults, unforgeable identities, and rollback-free honest storage.",
                },
                "monotonic_storage_interface_assurance": {
                    "backend_kind": SimulatedMonotonicCounterBackend.backend_kind,
                    "hardware_tpm_hsm_available": hw_probe["hardware_tpm_hsm_available"],
                    "provides_physical_hardware_assurance": False,
                    "note": "Out-of-band file-backed monotonic counter simulates TPM/HSM NV index rollback detection; real deployment requires physical hardware root-of-trust (TPM 2.0 NV / FIPS HSM).",
                },
                "distributed_protocol_implementation_evidence": {
                    "real_os_processes_loopback_tcp": True,
                    "asymmetric_ed25519_public_verifiability": True,
                    "complete_asynchronous_bft_smr_consensus_claimed": False,
                    "note": "Verifies single-shot BFT quorum certificates, fraud proofs, crash/rollback recovery, and epoch handover; does NOT implement full partial-synchrony leader view-change SMR liveness under adaptive network scheduling.",
                },
            },
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def _cli() -> int:
    parser = argparse.ArgumentParser(description="EspressoVM-13 BFT disclosure replica or audit runner")
    parser.add_argument("--serve-replica", action="store_true")
    parser.add_argument("--cluster-id", type=str)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--replica-id", type=int)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--seed-hex", type=str)
    parser.add_argument("--nv-counter", type=Path, default=None)
    parser.add_argument("--port-file", type=Path)
    parser.add_argument("--byzantine-equivocate", action="store_true")
    args = parser.parse_args()

    if args.serve_replica:
        seed_hex = args.seed_hex or os.environ.get("ESPRESSOVM_BFT_REPLICA_SEED_HEX")
        if not seed_hex:
            raise SystemExit("missing replica seed hex (--seed-hex or ESPRESSOVM_BFT_REPLICA_SEED_HEX)")
        _serve_bft_replica_forever(
            cluster_id=args.cluster_id,
            config_epoch=args.epoch,
            replica_id=args.replica_id,
            data_dir=args.data_dir,
            seed_hex=seed_hex,
            nv_counter_path=args.nv_counter,
            port_file=args.port_file,
            byzantine_equivocate=args.byzantine_equivocate,
        )
        return 0
    print(json.dumps(run_bft_disclosure_service_audit(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
