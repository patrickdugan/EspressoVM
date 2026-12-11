"""PQGC-03 staging artifact admission, separate from proof and settlement verdicts.

The operator authenticates the manifest digest through a control channel and
keeps the source checkout and spool under local ownership. The client executes
a SHA-256-pinned snapshot of the external transport script in a subprocess.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

from .proof_system import ProofStatement


PINNED_CORE_REPOSITORY = "https://github.com/patrickdugan/zk-rusto-no-bitcoino"
PINNED_CORE_COMMIT = "876f6df5a400c0600bded5123a3c4bb62bfe29bd"
PINNED_CORE_PATH = "integrations/flock-gym/pqgc03/pqgc_session.py"
PINNED_CORE_SHA256 = "1ff592b5bc6b6a5acf0b3868e8c0eac4392528bec2ee2be4edcd8185a79b99e8"
MAX_SCRIPT_BYTES = 96 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
NETWORKS = ("regtest", "signet", "testnet4", "staging")
PROFILE_BYTES = {"F6": 1013709616, "F2": 1047925840}
SECURITY_FLAGS = {
    "post_quantum": False,
    "malicious_garbling": False,
    "evaluator_label_acquisition": False,
    "production": False,
}
OPEN_REQUIREMENTS = [
    "authenticated evaluator input-label delivery",
    "malicious-garbler security qualification",
    "application statement to circuit input binding",
    "independent evaluator and output-label verification",
    "independent cryptographic release review",
]
RECEIPT_FIELDS = {
    "schema", "state", "session_id", "manifest_sha256", "profile_id", "network",
    "context_sha256", "context_binding", "ciphertext_file", "ciphertext_bytes",
    "ciphertext_sha256", "transport_verified", "evaluator_verdict", "settlement_authorized",
    "security_flags", "label_acquisition_bytes", "open_requirements",
}


class ArtifactAdmissionError(ValueError):
    """The transport artifact could not be admitted under the caller's pins."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ArtifactAdmissionError(message)


def _hex(value: object, label: str) -> str:
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
             f"{label} must be a lowercase SHA-256 digest")
    return value


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def _pairs(pairs: list) -> dict:
    value = {}
    for key, item in pairs:
        _require(key not in value, "duplicate JSON field")
        value[key] = item
    return value


def _json(raw: bytes, *, canonical: bool = False, limit: int = MAX_OUTPUT_BYTES) -> dict:
    _require(type(raw) is bytes and 0 < len(raw) <= limit, "JSON byte bound")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ArtifactAdmissionError("JSON constant")))
        _require(type(value) is dict, "JSON object required")
        if canonical:
            _require(_canonical(value) == raw, "noncanonical transport receipt")
        return value
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        raise ArtifactAdmissionError("invalid JSON receipt") from exc


def statement_context(statement: ProofStatement, *, network: str = "regtest") -> dict:
    """Canonical external context; this does not establish circuit input binding."""
    _require(type(statement) is ProofStatement, "ProofStatement required")
    _require(network in NETWORKS, "unsupported staging network")
    _require(type(statement.statement_id) is str
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", statement.statement_id) is not None,
             "statement identifier")
    for field in ("policy_digest", "claimed_state_root_hex", "expected_state_root_hex"):
        _hex(getattr(statement, field), field)
    _require(type(statement.payout_amount_sats) is int
             and 0 <= statement.payout_amount_sats <= 2_100_000_000_000_000,
             "payout amount must be integer satoshis in range")
    return {
        "schema": "espressovm-pqgc-context/v1",
        "domain": "espressovm/artifact-admission/v1",
        "application": "espressovm",
        "network": network,
        "statement": asdict(statement),
    }


def statement_context_sha256(statement: ProofStatement, *, network: str = "regtest") -> str:
    return hashlib.sha256(_canonical(statement_context(statement, network=network))).hexdigest()


@dataclass(frozen=True)
class ArtifactAdmission:
    """A checked transport result with no proof-acceptance or spend capability."""

    schema: str
    state: str
    statement_id: str
    session_id: str
    manifest_sha256: str
    context_sha256: str
    profile_id: str
    network: str
    ciphertext_bytes: int
    ciphertext_sha256: str
    handoff_state: str | None
    request_id: str | None
    transport_verified: bool = True
    context_binding: str = "external-context-only"
    evaluator_verdict: None = None
    settlement_authorized: bool = False
    security_qualification: str = "UNVERIFIED"


def _path(value: Path) -> str:
    path = os.path.abspath(os.fspath(value))
    _require("\0" not in path and len(os.fsencode(path)) <= 4096, "path encoding or length")
    return path


def _read_regular(path: Path, limit: int) -> bytes:
    _require(os.name == "posix", "PQGC staging transport requires POSIX")
    try:
        fd = os.open(_path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
                     "bounded regular file required")
            raw = source.read(limit + 1)
        _require(0 < len(raw) <= limit, "file byte bound")
        return raw
    except OSError as exc:
        raise ArtifactAdmissionError("cannot read regular input file") from exc


def _read_pinned_script(path: Path) -> str:
    raw = _read_regular(path, MAX_SCRIPT_BYTES)
    _require(hmac.compare_digest(hashlib.sha256(raw).hexdigest(), PINNED_CORE_SHA256),
             "PQGC core source digest mismatch")
    try:
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise ArtifactAdmissionError("core source encoding") from exc


def _run_bounded(source: str, arguments: list[str], timeout_seconds: float) -> bytes:
    """Execute the checked snapshot; bound both pipes and kill on timeout."""
    command = [sys.executable, "-I", "-c", source, *arguments]
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    except OSError as exc:
        raise ArtifactAdmissionError("could not start PQGC transport") from exc
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout_seconds
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            _require(remaining > 0, "PQGC transport timeout")
            for key, _ in selector.select(min(remaining, 0.25)):
                buffer = buffers[key.data]
                block = os.read(key.fileobj.fileno(), min(8192, MAX_OUTPUT_BYTES + 1 - len(buffer)))
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                buffer.extend(block)
                _require(len(buffer) <= MAX_OUTPUT_BYTES, "PQGC transport output byte bound")
        remaining = deadline - time.monotonic()
        _require(remaining > 0, "PQGC transport timeout")
        try:
            code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise ArtifactAdmissionError("PQGC transport timeout") from exc
        _require(code == 0, f"PQGC transport exited with status {code}")
        _require(not buffers["stderr"], "unexpected PQGC transport stderr")
        return bytes(buffers["stdout"])
    except BaseException:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        raise
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()


class PqgcArtifactClient:
    """Adapter for the independently pinned transport CLI, outside ProofVerifier."""

    def __init__(self, core_script: Path, *, timeout_seconds: float = 120.0):
        _require(type(timeout_seconds) in (int, float) and math.isfinite(timeout_seconds)
                 and 0 < timeout_seconds <= 3600, "transport timeout range")
        self.core_script = Path(core_script)
        self.timeout_seconds = float(timeout_seconds)

    def _invoke(self, action: str, statement: ProofStatement, manifest: Path, spool: Path, *,
                expected_manifest_sha256: str, expected_profile: str, expected_network: str,
                ciphertext: Path | None = None, offset: int = 0, request_id: str | None = None) -> ArtifactAdmission:
        _hex(expected_manifest_sha256, "trusted manifest digest")
        _require(expected_profile in PROFILE_BYTES, "F6 or F2 artifact profile required")
        context = statement_context_sha256(statement, network=expected_network)
        manifest_bytes = _read_regular(manifest, MAX_MANIFEST_BYTES)
        _require(hmac.compare_digest(hashlib.sha256(manifest_bytes).hexdigest(), expected_manifest_sha256),
                 "external manifest digest mismatch")
        envelope = _json(manifest_bytes, canonical=True, limit=MAX_MANIFEST_BYTES)
        _require(envelope.get("context") == {
            "application": "espressovm", "network": expected_network,
            "context_sha256": context, "binding": "external-context-only",
        }, "application context mismatch")
        _require(type(envelope.get("profile")) is dict
                 and envelope["profile"].get("id") == expected_profile, "manifest profile mismatch")
        _require(type(envelope.get("artifact")) is dict
                 and envelope["artifact"].get("kind") == "garbler-ciphertext", "synthetic artifact prohibited")
        expected_session = _hex(envelope.get("session_id"), "manifest session id")
        expected_ciphertext = _hex(envelope["artifact"].get("sha256"), "manifest ciphertext digest")
        arguments = [action, "--manifest", _path(manifest), "--spool", _path(spool),
                     "--expected-sha256", expected_manifest_sha256,
                     "--expected-context-sha256", context, "--expected-network", expected_network]
        if action == "receive":
            _require(ciphertext is not None, "ciphertext source required")
            _require(type(offset) is int and 0 <= offset <= PROFILE_BYTES[expected_profile], "receive offset")
            arguments += ["--source", _path(ciphertext), "--offset", str(offset)]
        elif action == "claim":
            arguments += ["--request-id", _hex(request_id, "caller-held request id")]
        source = _read_pinned_script(self.core_script)
        receipt = _json(_run_bounded(source, arguments, self.timeout_seconds), canonical=True)
        expected_fields = RECEIPT_FIELDS | ({"handoff_state", "request_id"} if action == "claim"
                                           else {"handoff_state"} if action == "inspect" else set())
        _require(set(receipt) == expected_fields, "transport receipt fields")
        _require(receipt["schema"] == "pqgc03-admission/v1"
                 and receipt["state"] == "ARTIFACT_READY_FOR_EVALUATION", "artifact readiness")
        _require(receipt["profile_id"] == expected_profile
                 and type(receipt["ciphertext_bytes"]) is int
                 and receipt["ciphertext_bytes"] == PROFILE_BYTES[expected_profile], "profile or size mismatch")
        _require(receipt["manifest_sha256"] == expected_manifest_sha256
                 and receipt["context_sha256"] == context
                 and receipt["network"] == expected_network, "transport binding mismatch")
        _require(receipt["context_binding"] == "external-context-only"
                 and receipt["ciphertext_file"] == "ciphertext.bin", "transport context/path contract")
        _require(receipt["transport_verified"] is True and receipt["evaluator_verdict"] is None
                 and receipt["settlement_authorized"] is False, "transport authority exceeded")
        _require(_canonical(receipt["security_flags"]) == _canonical(SECURITY_FLAGS)
                 and receipt["label_acquisition_bytes"] is None
                 and receipt["open_requirements"] == OPEN_REQUIREMENTS, "security qualification mismatch")
        for key in ("session_id", "ciphertext_sha256"):
            _hex(receipt[key], key)
        _require(receipt["session_id"] == expected_session
                 and receipt["ciphertext_sha256"] == expected_ciphertext, "artifact identity mismatch")
        if action == "inspect":
            _require(receipt["handoff_state"] in ("verified", "handed_off"), "artifact lifecycle state")
        if action == "claim":
            _require(receipt["handoff_state"] == "handed_off" and receipt["request_id"] == request_id,
                     "handoff request mismatch")
        return ArtifactAdmission(
            schema="espressovm-pqgc-artifact-admission/v1", state=receipt["state"],
            statement_id=statement.statement_id, session_id=receipt["session_id"],
            manifest_sha256=expected_manifest_sha256, context_sha256=context,
            profile_id=expected_profile, network=expected_network,
            ciphertext_bytes=receipt["ciphertext_bytes"], ciphertext_sha256=receipt["ciphertext_sha256"],
            handoff_state=receipt.get("handoff_state"), request_id=receipt.get("request_id"),
        )

    def receive(self, statement: ProofStatement, manifest: Path, spool: Path, ciphertext: Path, *,
                expected_manifest_sha256: str, expected_profile: str = "F6",
                expected_network: str = "regtest", offset: int = 0) -> ArtifactAdmission:
        return self._invoke("receive", statement, manifest, spool, ciphertext=ciphertext, offset=offset,
                            expected_manifest_sha256=expected_manifest_sha256,
                            expected_profile=expected_profile, expected_network=expected_network)

    def inspect(self, statement: ProofStatement, manifest: Path, spool: Path, *,
                expected_manifest_sha256: str, expected_profile: str = "F6",
                expected_network: str = "regtest") -> ArtifactAdmission:
        return self._invoke("inspect", statement, manifest, spool,
                            expected_manifest_sha256=expected_manifest_sha256,
                            expected_profile=expected_profile, expected_network=expected_network)

    def claim(self, statement: ProofStatement, manifest: Path, spool: Path, *,
              expected_manifest_sha256: str, request_id: str, expected_profile: str = "F6",
              expected_network: str = "regtest") -> ArtifactAdmission:
        return self._invoke("claim", statement, manifest, spool, request_id=request_id,
                            expected_manifest_sha256=expected_manifest_sha256,
                            expected_profile=expected_profile, expected_network=expected_network)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("context", "receive", "inspect", "claim"))
    parser.add_argument("--statement", type=Path, required=True)
    parser.add_argument("--network", choices=NETWORKS, default="regtest")
    parser.add_argument("--core-script", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--spool", type=Path)
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument("--profile", choices=PROFILE_BYTES, default="F6")
    parser.add_argument("--ciphertext", type=Path)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--request-id")
    parser.add_argument("--timeout-seconds", type=float, default=120)
    args = parser.parse_args(argv)
    try:
        fields = _json(_read_regular(args.statement, MAX_OUTPUT_BYTES))
        _require(set(fields) == set(ProofStatement.__dataclass_fields__), "statement fields")
        statement = ProofStatement(**fields)
        if args.action == "context":
            result = {"schema": "espressovm-pqgc-context-digest/v1",
                      "context_sha256": statement_context_sha256(statement, network=args.network),
                      "context_binding": "external-context-only", "settlement_authorized": False}
        else:
            _require(args.core_script is not None and args.manifest is not None and args.spool is not None,
                     "core script, manifest and spool are required")
            client = PqgcArtifactClient(args.core_script, timeout_seconds=args.timeout_seconds)
            result = asdict(client._invoke(args.action, statement, args.manifest, args.spool,
                            expected_manifest_sha256=args.expected_manifest_sha256,
                            expected_profile=args.profile, expected_network=args.network,
                            ciphertext=args.ciphertext, offset=args.offset, request_id=args.request_id))
        sys.stdout.buffer.write(_canonical(result))
        return 0
    except (ArtifactAdmissionError, OSError) as exc:
        sys.stderr.buffer.write(_canonical({"schema": "espressovm-pqgc-error/v1", "error": str(exc),
                                           "settlement_authorized": False}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
