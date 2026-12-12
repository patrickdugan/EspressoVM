import hashlib
from pathlib import Path
import tempfile
import unittest

from espressovm import testnet4 as t4


class TestTestnet4(unittest.TestCase):
    def test_known_journals(self):
        self.assertEqual(len(t4.expected("state")), 162)
        self.assertEqual(len(t4.expected("payment")), 221)
        for kind, digest in [
            ("state", "99ef772d0662c45fb70ff40ac1276d6901d3a0afccd8d5b49e48b18ccc0e2253"),
            ("payment", "247a01084a55d4e2684a1e440a39592a48c8b7979fc5579a0d0ba6ded0cf9f59"),
        ]:
            self.assertEqual(hashlib.sha256(t4.expected(kind)).hexdigest(), digest)

    def test_unknown_statement(self):
        with self.assertRaises(ValueError):
            t4.expected("mainnet")

    def test_binary_and_proof_limits(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "input"
            f.touch()
            with self.assertRaisesRegex(ValueError, "untrusted"):
                t4.verify("state", f, f, "0"*64)
            for size in (0, t4.LIMIT+1):
                with f.open("wb") as stream:
                    stream.truncate(size)
                with self.assertRaisesRegex(ValueError, "size"):
                    t4.verify("state", f, f, hashlib.sha256(f.read_bytes()).hexdigest())
