"""EspressoVM-12 Workstream C: Isolated Multi-Process Replicated Disclosure Authority.

Implements a real local multi-process reservation service over loopback TCP
(`127.0.0.1:0` ephemeral ports), durable SQLite (`WAL` + `synchronous=FULL`),
atomic staging + `os.fsync`, hash-chained append-only WAL journal, and
HMAC-SHA256 authenticated per-replica evidence binding:
    (reservation_id, policy_digest, payload_sha256, epoch, entry_hash)

Explicitly tests against real OS replica processes:
  1. Quorum commit (`N=3, Q=2`) with cryptographic verification of authenticated evidence
     and rejection of forged/mismatched policy or payload digests.
  2. Hard OS crash (`SIGKILL` / `TerminateProcess`) + process restart + exact-byte recovery.
  3. Network partition isolation (`[0]` vs `[1, 2]`): minority unavailability (`QUORUM_UNAVAILABLE`)
     strictly separated from global consistency.
  4. Interrupted / torn staging write recovery on restart without corrupting committed state.
  5. Storage rollback detection via peer-quorum anti-entropy (`ROLLBACK_DETECTED_BY_PEER_QUORUM`).
  6. Software-only rollback limit negative control: silent full-volume rollback on an
     intersecting replica contacted without peer anti-entropy permits conflicting commit `S2 != S1`
     (matching Lean theorem `rollback_violates_replicated_consistency`).
  7. Explicit trust-assumption & CFT (`N = 2f + 1`) vs BFT (`N = 3f + 1`) comparison against
     the abstract `ReplicatedDisclosure.lean` quorum model.

Safety boundary: synthetic payloads and synthetic ephemeral test HMAC keys only.
No real Bitcoin keys, no public network sockets, no committed credentials.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time


GENESIS_CHAIN_HASH = "0" * 64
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


def canonical_evidence_digest(reservation_id: str, policy_digest: str, payload_sha256: str) -> str:
    """Canonical SHA-256 binding reservation identity, immutable policy, and exact payload."""
    blob = json.dumps(
        {
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": payload_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def sign_replica_evidence(
    key_bytes: bytes,
    *,
    replica_id: int,
    reservation_id: str,
    policy_digest: str,
    payload_sha256: str,
    epoch: int,
    entry_hash: str,
) -> str:
    """Compute synthetic HMAC-SHA256 authenticating replica commitment evidence."""
    ev_digest = canonical_evidence_digest(reservation_id, policy_digest, payload_sha256)
    msg = f"espressovm-rep-v1|{replica_id}|{ev_digest}|{epoch}|{entry_hash}".encode("utf-8")
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


def verify_replica_evidence(key_bytes: bytes, evidence: dict) -> bool:
    """Verify authenticated replica evidence binds reservation_id, policy_digest, and payload_sha256."""
    required = (
        "replica_id",
        "reservation_id",
        "policy_digest",
        "payload_sha256",
        "evidence_digest",
        "epoch",
        "entry_hash",
        "signature_hex",
    )
    if any(k not in evidence for k in required):
        return False
    expected_ev = canonical_evidence_digest(
        evidence["reservation_id"], evidence["policy_digest"], evidence["payload_sha256"]
    )
    if not hmac.compare_digest(expected_ev, str(evidence["evidence_digest"])):
        return False
    expected_sig = sign_replica_evidence(
        key_bytes,
        replica_id=int(evidence["replica_id"]),
        reservation_id=str(evidence["reservation_id"]),
        policy_digest=str(evidence["policy_digest"]),
        payload_sha256=str(evidence["payload_sha256"]),
        epoch=int(evidence["epoch"]),
        entry_hash=str(evidence["entry_hash"]),
    )
    return hmac.compare_digest(expected_sig, str(evidence["signature_hex"]))


def _write_and_fsync_text(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


class ReplicaStorage:
    """Durable single-replica storage (SQLite WAL + synchronous=FULL + hash-chained journal)."""

    def __init__(self, replica_id: int, data_dir: Path, key_bytes: bytes) -> None:
        self.replica_id = replica_id
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_bytes = key_bytes
        self.db_path = self.data_dir / "replica.sqlite"
        self.journal_path = self.data_dir / "wal_journal.jsonl"
        self.staging_path = self.data_dir / "staging.tmp"
        self.torn_staging_recovered = False
        self.torn_staging_bytes = 0

        # Recover from any interrupted/torn staging write left by a hard crash
        if self.staging_path.exists():
            self.torn_staging_bytes = self.staging_path.stat().st_size
            self.staging_path.unlink()
            self.torn_staging_recovered = True

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reservations (
                reservation_id TEXT PRIMARY KEY,
                policy_digest TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                raw_payload_hex TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                entry_hash TEXT NOT NULL,
                evidence_digest TEXT NOT NULL,
                signature_hex TEXT NOT NULL
            )
            """
        )
        self._conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('last_epoch', '0')")
        self._conn.execute(
            "INSERT OR IGNORE INTO meta (k, v) VALUES ('chain_head_hash', ?)",
            (GENESIS_CHAIN_HASH,),
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _meta(self) -> tuple[int, str]:
        rows = dict(self._conn.execute("SELECT k, v FROM meta").fetchall())
        return int(rows["last_epoch"]), str(rows["chain_head_hash"])

    def inspect_state(self) -> dict:
        with self._lock:
            last_epoch, chain_head = self._meta()
            rows = self._conn.execute(
                "SELECT reservation_id, policy_digest, payload_sha256, epoch, entry_hash "
                "FROM reservations ORDER BY epoch"
            ).fetchall()
            return {
                "ok": True,
                "replica_id": self.replica_id,
                "pid": os.getpid(),
                "last_epoch": last_epoch,
                "chain_head_hash": chain_head,
                "reservation_count": len(rows),
                "torn_staging_recovered": self.torn_staging_recovered,
                "torn_staging_bytes": self.torn_staging_bytes,
                "reservations": [
                    {
                        "reservation_id": r[0],
                        "policy_digest": r[1],
                        "payload_sha256": r[2],
                        "epoch": r[3],
                        "entry_hash": r[4],
                    }
                    for r in rows
                ],
            }

    def check_reservation(self, reservation_id: str, policy_digest: str, payload_sha256: str) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, epoch, entry_hash, evidence_digest, signature_hex "
                "FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            last_epoch, chain_head = self._meta()
            if row is None:
                return {
                    "ok": True,
                    "status": "unreserved",
                    "replica_id": self.replica_id,
                    "last_epoch": last_epoch,
                    "chain_head_hash": chain_head,
                }
            if row[0] == policy_digest and row[1] == payload_sha256:
                return {
                    "ok": True,
                    "status": "exact_match",
                    "replica_id": self.replica_id,
                    "evidence": {
                        "replica_id": self.replica_id,
                        "reservation_id": reservation_id,
                        "policy_digest": row[0],
                        "payload_sha256": row[1],
                        "evidence_digest": row[5],
                        "epoch": row[3],
                        "entry_hash": row[4],
                        "signature_hex": row[6],
                    },
                }
            return {
                "ok": False,
                "status": "conflict",
                "reason": "conflicting_reservation_rejected",
                "replica_id": self.replica_id,
                "existing_policy_digest": row[0],
                "existing_payload_sha256": row[1],
            }

    def reserve(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        raw_payload_hex: str,
        expected_payload_sha256: str,
        min_epoch_floor: int = 0,
    ) -> dict:
        try:
            raw_bytes = bytes.fromhex(raw_payload_hex)
        except ValueError:
            return {"ok": False, "reason": "invalid_payload_hex", "replica_id": self.replica_id}
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_payload_sha256):
            return {
                "ok": False,
                "reason": "payload_sha256_mismatch",
                "replica_id": self.replica_id,
            }

        with self._lock:
            last_epoch, prev_hash = self._meta()
            if last_epoch < min_epoch_floor:
                return {
                    "ok": False,
                    "reason": "storage_rollback_detected_below_epoch_floor",
                    "replica_id": self.replica_id,
                    "observed_epoch": last_epoch,
                    "expected_epoch_floor": min_epoch_floor,
                }

            existing = self._conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, epoch, entry_hash, evidence_digest, signature_hex "
                "FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if existing is not None:
                if existing[0] == policy_digest and existing[1] == actual_sha:
                    return {
                        "ok": True,
                        "idempotent_replay": True,
                        "replica_id": self.replica_id,
                        "evidence": {
                            "replica_id": self.replica_id,
                            "reservation_id": reservation_id,
                            "policy_digest": existing[0],
                            "payload_sha256": existing[1],
                            "evidence_digest": existing[5],
                            "epoch": existing[3],
                            "entry_hash": existing[4],
                            "signature_hex": existing[6],
                        },
                    }
                return {
                    "ok": False,
                    "reason": "conflicting_reservation_rejected",
                    "replica_id": self.replica_id,
                    "existing_policy_digest": existing[0],
                    "existing_payload_sha256": existing[1],
                }

            new_epoch = last_epoch + 1
            ev_digest = canonical_evidence_digest(reservation_id, policy_digest, actual_sha)
            entry_hash = hashlib.sha256(
                f"{prev_hash}|{new_epoch}|{reservation_id}|{policy_digest}|{actual_sha}".encode("utf-8")
            ).hexdigest()
            sig_hex = sign_replica_evidence(
                self.key_bytes,
                replica_id=self.replica_id,
                reservation_id=reservation_id,
                policy_digest=policy_digest,
                payload_sha256=actual_sha,
                epoch=new_epoch,
                entry_hash=entry_hash,
            )
            journal_record = {
                "replica_id": self.replica_id,
                "epoch": new_epoch,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "reservation_id": reservation_id,
                "policy_digest": policy_digest,
                "payload_sha256": actual_sha,
                "evidence_digest": ev_digest,
                "signature_hex": sig_hex,
            }

            # Write-ahead stage + fsync before SQLite commit
            _write_and_fsync_text(self.staging_path, json.dumps(journal_record, sort_keys=True) + "\n")

            self._conn.execute(
                "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    reservation_id,
                    policy_digest,
                    actual_sha,
                    raw_payload_hex,
                    new_epoch,
                    entry_hash,
                    ev_digest,
                    sig_hex,
                ),
            )
            self._conn.execute("UPDATE meta SET v = ? WHERE k = 'last_epoch'", (str(new_epoch),))
            self._conn.execute("UPDATE meta SET v = ? WHERE k = 'chain_head_hash'", (entry_hash,))
            self._conn.commit()

            with self.journal_path.open("a", encoding="utf-8") as jfh:
                jfh.write(json.dumps(journal_record, sort_keys=True) + "\n")
                jfh.flush()
                os.fsync(jfh.fileno())
            if self.staging_path.exists():
                self.staging_path.unlink()

            return {
                "ok": True,
                "idempotent_replay": False,
                "replica_id": self.replica_id,
                "evidence": {
                    "replica_id": self.replica_id,
                    "reservation_id": reservation_id,
                    "policy_digest": policy_digest,
                    "payload_sha256": actual_sha,
                    "evidence_digest": ev_digest,
                    "epoch": new_epoch,
                    "entry_hash": entry_hash,
                    "signature_hex": sig_hex,
                },
            }

    def recover(self, reservation_id: str) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_digest, payload_sha256, raw_payload_hex, epoch, entry_hash, evidence_digest, signature_hex "
                "FROM reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                return {"ok": True, "found": False, "replica_id": self.replica_id}
            return {
                "ok": True,
                "found": True,
                "replica_id": self.replica_id,
                "raw_payload_hex": row[2],
                "evidence": {
                    "replica_id": self.replica_id,
                    "reservation_id": reservation_id,
                    "policy_digest": row[0],
                    "payload_sha256": row[1],
                    "evidence_digest": row[5],
                    "epoch": row[3],
                    "entry_hash": row[4],
                    "signature_hex": row[6],
                },
            }


def _serve_replica_process(replica_id: int, data_dir: Path, port_file: Path, key_hex: str) -> int:
    storage = ReplicaStorage(replica_id=replica_id, data_dir=data_dir, key_bytes=bytes.fromhex(key_hex))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(32)
    srv.settimeout(0.5)

    tmp_pf = port_file.with_suffix(".tmp")
    tmp_pf.write_text(json.dumps({"port": port, "pid": os.getpid(), "replica_id": replica_id}), encoding="utf-8")
    tmp_pf.replace(port_file)

    stop_flag = threading.Event()

    def handle_conn(conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > _MAX_TCP_LINE_BYTES:
                    conn.sendall((json.dumps({"ok": False, "reason": "request_too_large"}) + "\n").encode("utf-8"))
                    return
            if not buf:
                return
            req = json.loads(buf.decode("utf-8").strip())
            op = req.get("op")
            if op == "ping":
                st = storage.inspect_state()
                resp = {"ok": True, "replica_id": replica_id, "pid": os.getpid(), "last_epoch": st["last_epoch"]}
            elif op == "inspect":
                resp = storage.inspect_state()
            elif op == "check":
                resp = storage.check_reservation(req["reservation_id"], req["policy_digest"], req["payload_sha256"])
            elif op == "reserve":
                resp = storage.reserve(
                    reservation_id=req["reservation_id"],
                    policy_digest=req["policy_digest"],
                    raw_payload_hex=req["raw_payload_hex"],
                    expected_payload_sha256=req["expected_payload_sha256"],
                    min_epoch_floor=int(req.get("min_epoch_floor", 0)),
                )
            elif op == "recover":
                resp = storage.recover(req["reservation_id"])
            elif op == "shutdown":
                resp = {"ok": True, "replica_id": replica_id, "shutting_down": True}
                stop_flag.set()
            else:
                resp = {"ok": False, "reason": f"unknown_op:{op}"}
            conn.sendall((json.dumps(resp, sort_keys=True) + "\n").encode("utf-8"))
        except Exception as exc:
            try:
                conn.sendall((json.dumps({"ok": False, "reason": f"error:{exc}"}) + "\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            conn.close()

    try:
        while not stop_flag.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
    finally:
        srv.close()
        storage.close()
    return 0


class MultiProcessDisclosureCluster:
    """Coordinator managing `N` real isolated OS replica processes over loopback TCP."""

    def __init__(self, base_dir: Path, n_replicas: int = 3, quorum_size: int = 2) -> None:
        if n_replicas < 1 or quorum_size < 1 or quorum_size > n_replicas:
            raise ValueError("invalid (n_replicas, quorum_size)")
        self.base_dir = base_dir
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.n_replicas = n_replicas
        self.quorum_size = quorum_size
        self.strict_quorum_intersection = (2 * quorum_size) > n_replicas
        # Ephemeral per-run CSPRNG HMAC keys (never committed or reused outside this instance)
        self._keys: dict[int, bytes] = {i: secrets.token_bytes(32) for i in range(n_replicas)}
        self._procs: dict[int, subprocess.Popen] = {}
        self._ports: dict[int, int] = {}
        self._pids: dict[int, int] = {}
        self._last_seen_epochs: dict[int, int] = {i: 0 for i in range(n_replicas)}
        self.commit_history: list[dict] = []

    def replica_dir(self, rid: int) -> Path:
        return self.base_dir / f"replica_{rid}"

    def start_replica(self, rid: int) -> int:
        if rid in self._procs and self._procs[rid].poll() is None:
            return self._pids[rid]
        rdir = self.replica_dir(rid)
        rdir.mkdir(parents=True, exist_ok=True)
        port_file = rdir / "port.json"
        if port_file.exists():
            port_file.unlink()
        env = dict(os.environ)
        src_dir = str(Path(__file__).resolve().parents[1])
        env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["ESPRESSOVM_REPLICA_KEY_HEX"] = self._keys[rid].hex()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "espressovm.replicated_service",
                "--serve",
                "--replica-id",
                str(rid),
                "--data-dir",
                str(rdir),
                "--port-file",
                str(port_file),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._procs[rid] = proc
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"replica {rid} exited prematurely with rc={proc.returncode}")
            if port_file.exists():
                info = json.loads(port_file.read_text(encoding="utf-8"))
                self._ports[rid] = int(info["port"])
                self._pids[rid] = int(info["pid"])
                return self._pids[rid]
            time.sleep(0.02)
        raise TimeoutError(f"replica {rid} failed to start within 10s")

    def start_all(self) -> list[int]:
        return [self.start_replica(i) for i in range(self.n_replicas)]

    def kill_replica(self, rid: int) -> None:
        """Hard OS process kill (SIGKILL / TerminateProcess) without graceful shutdown."""
        proc = self._procs.get(rid)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
        self._ports.pop(rid, None)

    def stop_all(self) -> None:
        for rid in list(self._procs.keys()):
            try:
                if rid in self._ports:
                    self._rpc(rid, {"op": "shutdown"}, timeout=0.5)
            except Exception:
                pass
            proc = self._procs.get(rid)
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)
        self._procs.clear()
        self._ports.clear()

    def _rpc(self, rid: int, req: dict, timeout: float = 5.0) -> dict:
        port = self._ports.get(rid)
        if port is None:
            raise ConnectionError(f"replica {rid} offline")
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall((json.dumps(req, sort_keys=True) + "\n").encode("utf-8"))
            buf = b""
            while b"\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > _MAX_TCP_LINE_BYTES:
                    raise ValueError("rpc_response_too_large")
        return json.loads(buf.decode("utf-8").strip())

    def inspect_replica(self, rid: int) -> dict:
        return self._rpc(rid, {"op": "inspect"})

    def inject_torn_staging_write(self, rid: int) -> None:
        """Simulate an interrupted/torn disk staging write while replica is crashed."""
        staging = self.replica_dir(rid) / "staging.tmp"
        staging.write_bytes(b'{"replica_id": ' + str(rid).encode() + b', "epoch": 999, "truncated_power_loss')

    def snapshot_replica_storage(self, rid: int, snap_dir: Path) -> None:
        if snap_dir.exists():
            shutil.rmtree(snap_dir)
        shutil.copytree(self.replica_dir(rid), snap_dir)

    def restore_replica_storage_unsafe(self, rid: int, snap_dir: Path) -> None:
        """NEGATIVE CONTROL: silent full-volume disk snapshot rollback while replica is stopped."""
        rdir = self.replica_dir(rid)
        if rdir.exists():
            shutil.rmtree(rdir)
        shutil.copytree(snap_dir, rdir)

    def _reachable_ids(self, allowed_replicas: list[int] | None = None) -> list[int]:
        candidates = list(range(self.n_replicas)) if allowed_replicas is None else list(allowed_replicas)
        live: list[int] = []
        for rid in candidates:
            if rid not in self._ports:
                continue
            try:
                res = self._rpc(rid, {"op": "ping"}, timeout=3.0)
                if res.get("ok"):
                    live.append(rid)
            except Exception:
                continue
        return live

    def reserve_quorum(
        self,
        *,
        reservation_id: str,
        policy_digest: str,
        raw_payload: bytes,
        allowed_replicas: list[int] | None = None,
        enforce_epoch_floor: bool = True,
    ) -> dict:
        """Two-phase quorum reservation over live OS processes with authenticated evidence verification."""
        t0 = time.perf_counter()
        payload_sha = hashlib.sha256(raw_payload).hexdigest()
        live = self._reachable_ids(allowed_replicas)
        if len(live) < self.quorum_size:
            return {
                "committed": False,
                "service_available": False,
                "reason": "quorum_unavailable",
                "reachable_replicas": live,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        target = live[: self.quorum_size]
        # Phase 1: check conflicts across quorum before persisting
        for rid in target:
            chk = self._rpc(
                rid,
                {
                    "op": "check",
                    "reservation_id": reservation_id,
                    "policy_digest": policy_digest,
                    "payload_sha256": payload_sha,
                },
            )
            if not chk.get("ok"):
                return {
                    "committed": False,
                    "service_available": True,
                    "reason": chk.get("reason", "conflict"),
                    "rejecting_replica": rid,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }

        # Phase 2: durable fsync commit + authenticated evidence collection
        evidences: list[dict] = []
        for rid in target:
            floor = self._last_seen_epochs[rid] if enforce_epoch_floor else 0
            resp = self._rpc(
                rid,
                {
                    "op": "reserve",
                    "reservation_id": reservation_id,
                    "policy_digest": policy_digest,
                    "raw_payload_hex": raw_payload.hex(),
                    "expected_payload_sha256": payload_sha,
                    "min_epoch_floor": floor,
                },
            )
            if not resp.get("ok"):
                return {
                    "committed": False,
                    "service_available": True,
                    "reason": resp.get("reason", "reserve_failed"),
                    "failing_replica": rid,
                    "detail": resp,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            ev = resp.get("evidence")
            if (
                not isinstance(ev, dict)
                or type(ev.get("replica_id")) is not int
                or ev.get("replica_id") != rid
                or ev.get("reservation_id") != reservation_id
                or ev.get("policy_digest") != policy_digest
                or ev.get("payload_sha256") != payload_sha
                or not verify_replica_evidence(self._keys[rid], ev)
            ):
                return {
                    "committed": False,
                    "service_available": True,
                    "reason": "invalid_replica_hmac_evidence",
                    "failing_replica": rid,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            if int(ev["epoch"]) > self._last_seen_epochs[rid]:
                self._last_seen_epochs[rid] = int(ev["epoch"])
            evidences.append(ev)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        commit_entry = {
            "reservation_id": reservation_id,
            "policy_digest": policy_digest,
            "payload_sha256": payload_sha,
            "evidence_digest": canonical_evidence_digest(reservation_id, policy_digest, payload_sha),
            "quorum_replicas": [e["replica_id"] for e in evidences],
            "epochs": {str(e["replica_id"]): e["epoch"] for e in evidences},
        }
        self.commit_history.append(commit_entry)
        return {
            "committed": True,
            "service_available": True,
            "reason": "quorum_committed",
            "elapsed_ms": elapsed_ms,
            "quorum_certificate": {
                **commit_entry,
                "verified_signatures": len(evidences),
                "all_signatures_valid": True,
            },
            "replica_evidences": evidences,
        }

    def recover_exact_bytes(
        self,
        reservation_id: str,
        *,
        allowed_replicas: list[int] | None = None,
    ) -> dict:
        t0 = time.perf_counter()
        live = self._reachable_ids(allowed_replicas)
        if len(live) < self.quorum_size:
            return {
                "recovered": False,
                "service_available": False,
                "reason": "read_quorum_unavailable",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        target = live[: self.quorum_size]
        observed: dict[tuple[str, str], tuple[str, list[dict]]] = {}
        for rid in target:
            resp = self._rpc(rid, {"op": "recover", "reservation_id": reservation_id})
            if resp.get("found"):
                ev = resp.get("evidence")
                raw_hex = resp.get("raw_payload_hex")
                if (
                    not isinstance(ev, dict)
                    or type(ev.get("replica_id")) is not int
                    or ev.get("replica_id") != rid
                    or ev.get("reservation_id") != reservation_id
                    or not _is_strict_hex(raw_hex)
                    or not isinstance(ev.get("payload_sha256"), str)
                    or not _is_strict_hex(ev["payload_sha256"], 32)
                    or not verify_replica_evidence(self._keys[rid], ev)
                ):
                    return {
                        "recovered": False,
                        "service_available": True,
                        "reason": "corrupt_or_unauthenticated_replica_evidence",
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    }
                raw_bytes = bytes.fromhex(raw_hex)
                if not hmac.compare_digest(hashlib.sha256(raw_bytes).hexdigest(), ev["payload_sha256"].lower()):
                    return {
                        "recovered": False,
                        "service_available": True,
                        "reason": "corrupt_or_unauthenticated_replica_evidence",
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    }
                key = (ev["policy_digest"], ev["payload_sha256"])
                observed.setdefault(key, (raw_bytes.hex(), []))[1].append(ev)

        if len(observed) > 1:
            return {
                "recovered": False,
                "service_available": True,
                "consistency_violation_detected": True,
                "reason": "conflicting_replica_records_detected",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        if len(observed) == 1:
            (pol_dig, pay_sha), (raw_hex, evs) = next(iter(observed.items()))
            return {
                "recovered": True,
                "service_available": True,
                "reservation_id": reservation_id,
                "policy_digest": pol_dig,
                "payload_sha256": pay_sha,
                "raw_payload_hex": raw_hex,
                "verified_evidence_count": len(evs),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        return {
            "recovered": False,
            "service_available": True,
            "reason": "not_found_in_quorum",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    def audit_peer_rollback(self, suspect_rid: int) -> dict:
        """Software anti-entropy rollback check comparing suspect replica against live peers & epoch floor."""
        st = self.inspect_replica(suspect_rid)
        epoch_regressed = st["last_epoch"] < self._last_seen_epochs[suspect_rid]
        # Cross-check against live peers for missing committed reservations
        peer_reservations: dict[str, dict] = {}
        for rid in self._reachable_ids():
            if rid == suspect_rid:
                continue
            pst = self.inspect_replica(rid)
            for r in pst["reservations"]:
                peer_reservations[r["reservation_id"]] = r
        suspect_ids = {r["reservation_id"] for r in st["reservations"]}
        missing_from_suspect = sorted(set(peer_reservations.keys()) - suspect_ids)
        detected = epoch_regressed or bool(missing_from_suspect)
        return {
            "suspect_replica": suspect_rid,
            "observed_epoch": st["last_epoch"],
            "expected_epoch_floor": self._last_seen_epochs[suspect_rid],
            "epoch_regressed": epoch_regressed,
            "missing_peer_committed_reservations": missing_from_suspect,
            "rollback_detected_by_software_anti_entropy": detected,
        }

    def global_consistency_holds(self) -> bool:
        by_res: dict[str, set[tuple[str, str]]] = {}
        for c in self.commit_history:
            by_res.setdefault(c["reservation_id"], set()).add((c["policy_digest"], c["payload_sha256"]))
        return all(len(v) <= 1 for v in by_res.values())


def run_multiprocess_disclosure_service_audit() -> dict:
    """Execute full EspressoVM-12 Workstream C operational test suite against real OS replica processes."""
    tmp_root = Path(tempfile.mkdtemp(prefix="espressovm12_rep_svc_"))
    try:
        # ---- Cluster 1: Quorum commit, auth tamper check, SIGKILL crash + torn write + restart, partition, peer-detected rollback ----
        c1 = MultiProcessDisclosureCluster(tmp_root / "cluster_main", n_replicas=3, quorum_size=2)
        try:
            initial_pids = c1.start_all()
            policy_dig = hashlib.sha256(b"espressovm12-synthetic-policy-001").hexdigest()
            payload_1 = b"espressovm12-synthetic-exact-spend-payload-v1"
            payload_1_sha = hashlib.sha256(payload_1).hexdigest()

            # Take pre-commit full-volume snapshot of replica 1 for later rollback test
            snap_r1 = tmp_root / "snap_r1_precommit"
            c1.kill_replica(1)
            c1.snapshot_replica_storage(1, snap_r1)
            c1.start_replica(1)

            # 1. Quorum commit [0, 1] with authenticated evidence binding
            res_commit = c1.reserve_quorum(
                reservation_id="claim-001-recovery",
                policy_digest=policy_dig,
                raw_payload=payload_1,
                allowed_replicas=[0, 1],
            )
            ev0 = res_commit["replica_evidences"][0]
            # Verify tampered policy_digest fails evidence verification!
            tampered_ev = dict(ev0)
            tampered_ev["policy_digest"] = hashlib.sha256(b"tampered-policy").hexdigest()
            tampered_policy_rejected = not verify_replica_evidence(c1._keys[ev0["replica_id"]], tampered_ev)
            tampered_payload_ev = dict(ev0)
            tampered_payload_ev["payload_sha256"] = hashlib.sha256(b"tampered-payload").hexdigest()
            tampered_payload_rejected = not verify_replica_evidence(c1._keys[ev0["replica_id"]], tampered_payload_ev)

            # 2. Hard SIGKILL crash of replica 0 + exact-byte recovery from surviving [1, 2] + conflict rejection
            pid0_before = c1._pids[0]
            c1.kill_replica(0)
            rec_under_crash = c1.recover_exact_bytes("claim-001-recovery")
            conflict_under_crash = c1.reserve_quorum(
                reservation_id="claim-001-recovery",
                policy_digest=policy_dig,
                raw_payload=b"conflicting-spend-attempt",
            )
            # 3. Interrupted / torn staging write injection while replica 0 is down -> restart replica 0
            c1.inject_torn_staging_write(0)
            pid0_after = c1.start_replica(0)
            st0_after = c1.inspect_replica(0)
            rec_after_restart = c1.recover_exact_bytes("claim-001-recovery", allowed_replicas=[0, 2])

            # 4. Network partition: minority [0] unavailable, majority [1, 2] rejects conflict & allows exact replay
            part_minority = c1.reserve_quorum(
                reservation_id="claim-001-recovery",
                policy_digest=policy_dig,
                raw_payload=b"minority-conflict",
                allowed_replicas=[0],
            )
            part_majority_conflict = c1.reserve_quorum(
                reservation_id="claim-001-recovery",
                policy_digest=policy_dig,
                raw_payload=b"majority-conflict",
                allowed_replicas=[1, 2],
            )
            part_majority_replay = c1.reserve_quorum(
                reservation_id="claim-001-recovery",
                policy_digest=policy_dig,
                raw_payload=payload_1,
                allowed_replicas=[1, 2],
            )

            # Benchmark 10 fresh multi-process quorum authorizations on healthy cluster before injecting rollback
            latencies_ms: list[float] = []
            for idx in range(10):
                r = c1.reserve_quorum(
                    reservation_id=f"bench-claim-{idx}",
                    policy_digest=policy_dig,
                    raw_payload=f"espressovm12-bench-payload-{idx}".encode(),
                )
                assert r["committed"], r
                latencies_ms.append(r["elapsed_ms"])
            latencies_sorted = sorted(latencies_ms)

            # 5. Storage rollback detection (full-volume snapshot restore on replica 1 detected by peer anti-entropy + epoch floor)
            c1.kill_replica(1)
            c1.restore_replica_storage_unsafe(1, snap_r1)
            c1.start_replica(1)
            rb_audit = c1.audit_peer_rollback(1)
            rb_blocked_by_floor = c1.reserve_quorum(
                reservation_id="claim-post-rollback-epoch-probe",
                policy_digest=policy_dig,
                raw_payload=b"post-rollback-write-blocked-by-epoch-floor",
                allowed_replicas=[1, 2],
                enforce_epoch_floor=True,
            )
            c1_consistent = c1.global_consistency_holds()
        finally:
            c1.stop_all()

        # ---- Cluster 2: Negative Control — Software-Only Rollback Limit ----
        # Without an external peer/HSM epoch floor, silent full-volume snapshot rollback on intersecting
        # replica 1 while replica 0 is offline allows [1, 2] to commit a conflicting spend S2 != S1!
        c2 = MultiProcessDisclosureCluster(tmp_root / "cluster_rollback_limit", n_replicas=3, quorum_size=2)
        try:
            c2.start_all()
            snap_r1_c2 = tmp_root / "snap_r1_c2"
            c2.kill_replica(1)
            c2.snapshot_replica_storage(1, snap_r1_c2)
            c2.start_replica(1)

            pol2 = hashlib.sha256(b"espressovm12-rollback-limit-policy").hexdigest()
            s1_res = c2.reserve_quorum(
                reservation_id="dom-rollback-limit",
                policy_digest=pol2,
                raw_payload=b"payload-S1-original",
                allowed_replicas=[0, 1],
            )
            # Replica 0 crashes; replica 1 silently rolls back disk snapshot; fresh client lacks floor -> [1, 2] commits S2!
            c2.kill_replica(0)
            c2.kill_replica(1)
            c2.restore_replica_storage_unsafe(1, snap_r1_c2)
            c2.start_replica(1)
            s2_res = c2.reserve_quorum(
                reservation_id="dom-rollback-limit",
                policy_digest=pol2,
                raw_payload=b"payload-S2-conflicting",
                allowed_replicas=[1, 2],
                enforce_epoch_floor=False,
            )
            software_only_limit_confirmed = (
                s1_res["committed"]
                and s2_res["committed"]
                and (not c2.global_consistency_holds())
            )
        finally:
            c2.stop_all()

        return {
            "schema": "espressovm-multiprocess-disclosure-service-v1",
            "tranche": "EspressoVM-12",
            "transport": "isolated loopback TCP (127.0.0.1 ephemeral ports), separate OS processes per replica",
            "storage_engine": "per-replica SQLite WAL (synchronous=FULL) + atomic staging.tmp fsync + hash-chained wal_journal.jsonl",
            "authenticated_evidence_binding": {
                "scheme": "HMAC-SHA256 over canonical SHA256(reservation_id, policy_digest, payload_sha256) + replica_id + epoch + entry_hash",
                "binds_reservation_id": True,
                "binds_immutable_policy_digest": True,
                "binds_exact_payload_sha256": True,
                "tampered_policy_digest_rejected": tampered_policy_rejected,
                "tampered_payload_sha256_rejected": tampered_payload_rejected,
            },
            "operational_scenarios": {
                "quorum_commit_N3_Q2": {
                    "distinct_os_process_count": len(set(initial_pids)),
                    "committed": res_commit["committed"],
                    "all_signatures_valid": res_commit["quorum_certificate"]["all_signatures_valid"],
                    "elapsed_ms": res_commit["elapsed_ms"],
                },
                "hard_kill_crash_and_exact_byte_recovery": {
                    "restarted_with_new_os_pid": pid0_after != pid0_before,
                    "exact_bytes_recovered_under_1_crash": (
                        rec_under_crash["recovered"]
                        and rec_under_crash["payload_sha256"] == payload_1_sha
                        and bytes.fromhex(rec_under_crash["raw_payload_hex"]) == payload_1
                    ),
                    "conflicting_spend_rejected_under_1_crash": (
                        (not conflict_under_crash["committed"])
                        and conflict_under_crash["reason"] == "conflicting_reservation_rejected"
                    ),
                    "exact_bytes_recovered_after_restart": (
                        rec_after_restart["recovered"]
                        and rec_after_restart["payload_sha256"] == payload_1_sha
                    ),
                },
                "interrupted_torn_write_recovery": {
                    "torn_staging_file_cleaned_on_restart": st0_after["torn_staging_recovered"],
                    "torn_staging_bytes_discarded": st0_after["torn_staging_bytes"],
                    "prior_committed_state_preserved": st0_after["reservation_count"] >= 1,
                },
                "network_partition_isolation": {
                    "minority_partition_unavailable": (
                        (not part_minority["committed"]) and (not part_minority["service_available"])
                    ),
                    "majority_partition_rejects_conflict": (
                        (not part_majority_conflict["committed"])
                        and part_majority_conflict["reason"] == "conflicting_reservation_rejected"
                    ),
                    "majority_partition_permits_exact_replay": part_majority_replay["committed"],
                    "global_consistency_preserved": c1_consistent,
                },
                "storage_rollback_detection_with_peer_anti_entropy": {
                    "epoch_regression_detected": rb_audit["epoch_regressed"],
                    "missing_peer_reservation_detected": "claim-001-recovery" in rb_audit["missing_peer_committed_reservations"],
                    "rollback_detected_by_software_anti_entropy": rb_audit["rollback_detected_by_software_anti_entropy"],
                    "conflicting_commit_blocked_by_epoch_floor": (
                        (not rb_blocked_by_floor["committed"])
                        and rb_blocked_by_floor["reason"] == "storage_rollback_detected_below_epoch_floor"
                    ),
                },
                "negative_control_software_only_blind_rollback_limit": {
                    "s1_committed": s1_res["committed"],
                    "s2_conflicting_committed_after_silent_rollback": s2_res["committed"],
                    "global_consistency_violated": not c2.global_consistency_holds(),
                    "matches_lean_theorem_rollback_violates_replicated_consistency": software_only_limit_confirmed,
                },
            },
            "latency_benchmark_10_commits_ms": {
                "samples_n": len(latencies_ms),
                "min_ms": latencies_sorted[0],
                "median_ms": round(0.5 * (latencies_sorted[4] + latencies_sorted[5]), 3),
                "max_ms": latencies_sorted[-1],
                "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 3),
            },
            "comparison_with_abstract_lean_model": {
                "abstract_model_module": "lean/EspressoVM/ReplicatedDisclosure.lean",
                "abstract_assumptions_realized_by_service": [
                    "Strict quorum intersection (N=3, Q=2 -> 2*Q > N) across separate OS processes.",
                    "Crash-safe WAL + fsync + atomic staging temp-file recovery on hard SIGKILL restart.",
                    "Exact-byte recovery and authenticated evidence binding (reservation_id, policy_digest, payload_sha256).",
                    "Strict separation of minority-partition unavailability from global consistency.",
                ],
                "gaps_remaining_beyond_software_service": [
                    "Software-only rollback detection fails if an intersecting replica silently restores a full disk snapshot while peers carrying higher epochs are unreachable (confirmed by negative control).",
                    "Does not prevent out-of-band key egress if a host compromises raw PQSB openings outside the reservation API.",
                ],
            },
            "replica_trust_and_fault_model_boundaries": {
                "fault_model_implemented": "CRASH_FAULT_TOLERANT_CFT_ONLY (N = 2f + 1; tolerates f = 1 crash fault under rollback-free storage)",
                "byzantine_fault_tolerance_achieved": False,
                "cft_vs_bft_distinction": (
                    "Under CFT (N=3, Q=2), every non-crashed replica faithfully checks existing reservations and enforces "
                    "monotonic writes; a single Byzantine replica can equivocate to two disjoint subsets [0, 1] and [1, 2] "
                    "and violate one-time PQSB safety. Tolerating f = 1 Byzantine replica requires N >= 3f + 1 = 4, Q >= 2f + 1 = 3 "
                    "with asymmetric public-key quorum certificates and still requires rollback-resistant hardware (HSM/TPM monotonic counters) "
                    "against full-volume snapshot rollbacks."
                ),
                "per_replica_trust_assumptions": [
                    "Honest-but-crash-prone execution (no intentional equivocation).",
                    "Non-volatile monotonic storage (hardware/NVMe/HSM monotonic counter or reachable anti-entropy peers).",
                    "Exclusive custody of signing egress (no unmediated key leakage bypassing reserve_quorum).",
                ],
                "software_only_rollback_detection_limits": (
                    "Peer anti-entropy and epoch-floor checks detect 1-replica rollback ONLY when at least one non-rolled-back "
                    "peer or external monotonic witness is consulted before authorizing a new spend. Full-volume rollback of "
                    "an intersecting replica during peer outage, or simultaneous majority rollback, cannot be prevented in software alone."
                ),
            },
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def _cli() -> int:
    parser = argparse.ArgumentParser(description="EspressoVM multi-process replicated disclosure replica daemon")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--replica-id", type=int, required=True)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--key-hex", type=str, default=None)
    args = parser.parse_args()
    if args.serve:
        key_hex = args.key_hex or os.environ.get("ESPRESSOVM_REPLICA_KEY_HEX")
        if not key_hex:
            raise SystemExit("missing replica key hex (--key-hex or ESPRESSOVM_REPLICA_KEY_HEX)")
        return _serve_replica_process(args.replica_id, args.data_dir, args.port_file, key_hex)
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
