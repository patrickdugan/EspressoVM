"""Owned synthetic controls for the external PQGC transport adapter."""

from __future__ import annotations

from dataclasses import asdict, replace
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from espressovm import FIXTURES_DIR
from espressovm import artifact_admission as aa
from espressovm.proof_system import ProofStatement, ProofVerifier, VerificationVerdict


class ArtifactAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="espressovm-pqgc-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.script = self.root / "mock_transport.py"
        self.manifest_path = self.root / "manifest.json"
        self.spool = self.root / "spool"
        self.statement = ProofStatement("owned-claim-1", "11" * 32, "22" * 32, "33" * 32, 10000)
        self.context = aa.statement_context_sha256(self.statement)
        # This envelope and fake tool exercise the adapter contract, with the
        # tool pin patched only inside each test. They contain no proof data.
        self.manifest = {
            "session_id": "44" * 32,
            "context": {"application": "espressovm", "network": "regtest",
                        "context_sha256": self.context, "binding": "external-context-only"},
            "profile": {"id": "F6"}, "artifact": {"kind": "garbler-ciphertext", "sha256": "55" * 32},
        }
        self.write_manifest()
        self.receipt = {
            "schema": "pqgc03-admission/v1", "state": "ARTIFACT_READY_FOR_EVALUATION",
            "session_id": "44" * 32, "manifest_sha256": self.anchor, "profile_id": "F6",
            "network": "regtest", "context_sha256": self.context,
            "context_binding": "external-context-only", "ciphertext_file": "ciphertext.bin",
            "ciphertext_bytes": aa.PROFILE_BYTES["F6"], "ciphertext_sha256": "55" * 32,
            "transport_verified": True, "evaluator_verdict": None, "settlement_authorized": False,
            "security_flags": aa.SECURITY_FLAGS.copy(), "label_acquisition_bytes": None,
            "open_requirements": aa.OPEN_REQUIREMENTS.copy(), "handoff_state": "verified",
        }

    def write_manifest(self):
        raw = aa._canonical(self.manifest)
        self.manifest_path.write_bytes(raw)
        self.anchor = hashlib.sha256(raw).hexdigest()

    def install_tool(self, raw: bytes | None = None, *, source: str | None = None):
        if source is None:
            raw = aa._canonical(self.receipt) if raw is None else raw
            source = f"import sys\nsys.stdout.buffer.write({raw!r})\n"
        self.script.write_text(source, encoding="utf-8")
        return patch.object(aa, "PINNED_CORE_SHA256", hashlib.sha256(self.script.read_bytes()).hexdigest())

    def inspect(self, **overrides):
        arguments = {"expected_manifest_sha256": self.anchor}
        arguments.update(overrides)
        return aa.PqgcArtifactClient(self.script, timeout_seconds=5).inspect(
            self.statement, self.manifest_path, self.spool, **arguments
        )

    def test_w5_separate_pin_and_geometry(self):
        self.manifest["profile"]["id"] = "W5"
        self.write_manifest()
        self.receipt.update(profile_id="W5", manifest_sha256=self.anchor,
                            ciphertext_bytes=5347386944)
        with self.install_tool():
            with self.assertRaisesRegex(aa.ArtifactAdmissionError, "source digest"):
                self.inspect(expected_profile="W5")
            with self.assertRaisesRegex(aa.ArtifactAdmissionError, "staging network"):
                self.inspect(expected_profile="W5", expected_network="signet")
        pin = hashlib.sha256(self.script.read_bytes()).hexdigest()
        with patch.object(aa, "W5_CORE_SHA256", pin):
            self.assertEqual(self.inspect(expected_profile="W5").ciphertext_bytes, 5347386944)
            with self.assertRaisesRegex(aa.ArtifactAdmissionError, "source digest"):
                aa._read_pinned_script(self.script)
        self.receipt["ciphertext_bytes"] -= 16
        self.install_tool()
        with patch.object(aa, "W5_CORE_SHA256", hashlib.sha256(self.script.read_bytes()).hexdigest()):
            with self.assertRaisesRegex(aa.ArtifactAdmissionError, "profile or size"):
                self.inspect(expected_profile="W5")

    def test_context_golden_vector(self):
        vector = json.loads((FIXTURES_DIR / "pqgc03_context_vector.json").read_text())
        statement = ProofStatement(**vector["statement"])
        self.assertEqual(aa.statement_context_sha256(statement, network=vector["network"]),
                         vector["context_sha256"])

    def test_every_statement_field_and_network_change_context(self):
        for field, value in (("statement_id", "owned-claim-2"), ("policy_digest", "77" * 32),
                             ("claimed_state_root_hex", "88" * 32), ("expected_state_root_hex", "99" * 32),
                             ("payout_amount_sats", 10001)):
            with self.subTest(field=field):
                self.assertNotEqual(self.context, aa.statement_context_sha256(replace(self.statement, **{field: value})))
        self.assertNotEqual(self.context, aa.statement_context_sha256(self.statement, network="staging"))

    def test_invalid_statement_values_rejected(self):
        for field, value in (("payout_amount_sats", True), ("payout_amount_sats", 1.5),
                             ("payout_amount_sats", -1), ("policy_digest", "AA" * 32),
                             ("claimed_state_root_hex", "bad"), ("statement_id", "../claim")):
            with self.subTest(field=field, value=value), self.assertRaises(aa.ArtifactAdmissionError):
                aa.statement_context_sha256(replace(self.statement, **{field: value}))

    def test_admission_type_has_no_verifier_acceptance_or_dispute_capability(self):
        with self.install_tool():
            result = self.inspect()
        self.assertIsInstance(result, aa.ArtifactAdmission)
        self.assertNotIsInstance(result, VerificationVerdict)
        self.assertFalse(issubclass(aa.PqgcArtifactClient, ProofVerifier))
        for key in ("accepted", "disprove_preimage_hex", "disprove_hash_lock_hex", "post_quantum_sound"):
            self.assertFalse(hasattr(result, key))
        self.assertIs(result.settlement_authorized, False)
        self.assertIsNone(result.evaluator_verdict)
        self.assertEqual(result.security_qualification, "UNVERIFIED")

    def test_receive_arguments_preserve_control_plane_pins(self):
        receipt = {k: v for k, v in self.receipt.items() if k != "handoff_state"}
        raw = aa._canonical(receipt)
        source = (
            "import sys\n"
            "assert sys.argv[1] == 'receive'\n"
            f"assert sys.argv[sys.argv.index('--expected-sha256')+1] == {self.anchor!r}\n"
            f"assert sys.argv[sys.argv.index('--expected-context-sha256')+1] == {self.context!r}\n"
            "assert '--allow-synthetic' not in sys.argv\n"
            f"sys.stdout.buffer.write({raw!r})\n"
        )
        with self.install_tool(source=source):
            result = aa.PqgcArtifactClient(self.script).receive(
                self.statement, self.manifest_path, self.spool, self.root / "ciphertext.ct",
                expected_manifest_sha256=self.anchor,
            )
        self.assertIsNone(result.handoff_state)

    def test_claim_requires_matching_caller_held_request_id(self):
        request = "66" * 32
        self.receipt.update(handoff_state="handed_off", request_id=request)
        with self.install_tool():
            client = aa.PqgcArtifactClient(self.script)
            result = client.claim(self.statement, self.manifest_path, self.spool,
                                  expected_manifest_sha256=self.anchor, request_id=request)
            self.assertEqual(result.request_id, request)
            with self.assertRaises(aa.ArtifactAdmissionError):
                client.claim(self.statement, self.manifest_path, self.spool,
                             expected_manifest_sha256=self.anchor, request_id="77" * 32)

    def test_child_cannot_promote_authority_or_change_binding(self):
        original = copy.deepcopy(self.receipt)
        replacements = {
            "settlement_authorized": True, "evaluator_verdict": {"accepted": True},
            "transport_verified": 1, "state": "SYNTHETIC_TRANSPORT_VERIFIED",
            "profile_id": "F2", "network": "staging", "manifest_sha256": "aa" * 32,
            "context_sha256": "bb" * 32, "ciphertext_bytes": True,
            "session_id": "cc" * 32, "ciphertext_sha256": "dd" * 32,
            "ciphertext_file": "../payload", "context_binding": "circuit-proven",
            "label_acquisition_bytes": 0, "open_requirements": [],
        }
        for key, value in replacements.items():
            with self.subTest(key=key):
                self.receipt = {**original, key: value}
                with self.install_tool(), self.assertRaises(aa.ArtifactAdmissionError):
                    self.inspect()
        for key in aa.SECURITY_FLAGS:
            self.receipt = copy.deepcopy(original)
            self.receipt["security_flags"][key] = True
            with self.subTest(flag=key), self.install_tool(), self.assertRaises(aa.ArtifactAdmissionError):
                self.inspect()

    def test_unknown_receipt_fields_rejected(self):
        self.receipt["accepted"] = True
        with self.install_tool(), self.assertRaises(aa.ArtifactAdmissionError):
            self.inspect()

    def test_duplicate_noncanonical_and_trailing_receipts_rejected(self):
        raw = aa._canonical(self.receipt)
        for payload in (b'{"schema":"pqgc03-admission/v1",' + raw[1:],
                        json.dumps(self.receipt).encode(), raw + b"{}", b"\xff"):
            with self.subTest(payload=payload[:30]), self.install_tool(payload):
                with self.assertRaises(aa.ArtifactAdmissionError):
                    self.inspect()

    def test_wrong_external_manifest_pin_rejected(self):
        with self.assertRaises(aa.ArtifactAdmissionError):
            self.inspect(expected_manifest_sha256="00" * 32)

    def test_wrong_application_and_synthetic_envelopes_rejected(self):
        self.manifest["context"]["application"] = "different-app"
        self.write_manifest()
        with self.assertRaises(aa.ArtifactAdmissionError):
            self.inspect()
        self.manifest["context"]["application"] = "espressovm"
        self.manifest["artifact"]["kind"] = "synthetic-transport-fixture"
        self.write_manifest()
        with self.assertRaises(aa.ArtifactAdmissionError):
            self.inspect()

    def test_source_digest_and_symlink_changes_rejected(self):
        with self.install_tool():
            original = self.script.read_bytes()
            self.script.write_bytes(original + b"# unexpected mutation\n")
            with self.assertRaises(aa.ArtifactAdmissionError):
                self.inspect()
            alternate = self.root / "alternate.py"
            alternate.write_bytes(original)
            self.script.unlink()
            self.script.symlink_to(alternate)
            with self.assertRaises(aa.ArtifactAdmissionError):
                self.inspect()

    def test_both_output_streams_are_bounded(self):
        for channel in ("stdout", "stderr"):
            code = f"import sys\nsys.{channel}.buffer.write(b'x' * {aa.MAX_OUTPUT_BYTES + 1})\n"
            with self.subTest(channel=channel), self.assertRaises(aa.ArtifactAdmissionError):
                aa._run_bounded(code, [], 5)

    def test_timeout_kills_subprocess(self):
        with self.assertRaisesRegex(aa.ArtifactAdmissionError, "timeout"):
            aa._run_bounded("import time\ntime.sleep(10)\n", [], 0.05)

    def test_child_failure_and_unexpected_stderr_rejected(self):
        for code in ("raise SystemExit(7)\n", "import sys\nsys.stderr.write('unexpected')\n"):
            with self.subTest(code=code), self.assertRaises(aa.ArtifactAdmissionError):
                aa._run_bounded(code, [], 5)

    @unittest.skipUnless(os.environ.get("PQGC03_CORE_SCRIPT"), "set PQGC03_CORE_SCRIPT for pinned cross-repository control")
    def test_real_pinned_core_rejects_forged_tiny_f6_manifest(self):
        core_path = Path(os.environ["PQGC03_CORE_SCRIPT"])
        self.assertEqual(hashlib.sha256(core_path.read_bytes()).hexdigest(), aa.PINNED_CORE_SHA256)
        spec = importlib.util.spec_from_file_location("pqgc_cross_repo_control", core_path)
        core = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = core
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(core)
        payload = self.root / "synthetic.ct"
        payload.write_bytes(b"\x00" * core.PROFILES["TEST"]["ciphertext_bytes"])
        manifest_path = self.root / "real-synthetic.json"
        manifest = core.build_manifest(payload, manifest_path, profile_id="TEST", synthetic=True,
                                       context_sha256=self.context, network="regtest")
        manifest["profile"]["id"] = "F6"
        manifest["artifact"]["kind"] = "garbler-ciphertext"
        manifest_path.write_bytes(core.canonical(manifest))
        digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        client = aa.PqgcArtifactClient(core_path)
        with self.assertRaisesRegex(aa.ArtifactAdmissionError, "exited with status 2"):
            client.receive(self.statement, manifest_path, self.spool, payload,
                           expected_manifest_sha256=digest)
        self.assertFalse(self.spool.exists())


if __name__ == "__main__":
    unittest.main()
