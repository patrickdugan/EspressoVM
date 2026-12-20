import hashlib
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from handle import Directory, Output, Proposal, Request, WalletIntent


def digest(i):
    return hashlib.sha256(f"dummy:{i}".encode()).hexdigest()


def script(i):
    return "0020" + digest(i)


def candidate(r, t, script_override=None, sats_override=None):
    i = WalletIntent(r, script(0), ((digest("coin"), 5100),), None, 100, 600)
    output = Output(script_override or script(0), sats_override or r.sats)
    tx = Proposal(t, (digest("coin"),), (output,), "regtest", "BTC")
    return i, tx


class TestDirectory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "directory.db"
        self.d = Directory(self.path)
        self.addCleanup(self.d.db.close)
        self.r = Request("$olive", digest("owner"), 1, "a"*32, 5000)
        self.d.install(self.r.handle, self.r.pin, 1, [script(i) for i in range(32)])

    def test_concurrent_senders(self):
        def reserve(i):
            d = Directory(self.path)
            try:
                return d.reserve(replace(self.r, invoice=f"{i:032x}"), 100).script
            finally:
                d.db.close()
        with ThreadPoolExecutor(max_workers=8) as pool:
            issued = list(pool.map(reserve, range(32)))
        self.assertEqual(len(set(issued)), 32)
        with self.assertRaises(ValueError):
            reserve(33)

    def test_restart_and_replay(self):
        t = self.d.reserve(self.r, 0)
        other = Directory(self.path)
        self.addCleanup(other.db.close)
        self.assertEqual(t, other.reserve(self.r, 50))
        other.admit(*candidate(self.r, t), 51)
        with self.assertRaises(ValueError):
            self.d.admit(*candidate(self.r, t), 51)
        with self.assertRaises(ValueError):
            self.d.reserve(self.r, 52)

    def test_expired_slot_never_recycled(self):
        t = self.d.reserve(self.r, 1)
        with self.assertRaises(ValueError):
            self.d.reserve(self.r, 601)
        other = replace(self.r, invoice="b"*32)
        self.assertNotEqual(t.script, self.d.reserve(other, 602).script)

    def test_wrong_binding(self):
        t = self.d.reserve(self.r, 1)
        for field, value in [('pin', digest(999)), ('epoch', 2), ('sats', 1),
                             ('handle', '$olіve'), ('network', 'mainnet')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.d.reserve(replace(self.r, **{field:value}), 10)
        for proposal, output, amount in [(t,script(31),5000), (t,t.script,4999),
                                         (replace(t, expires=999), t.script,5000)]:
            with self.assertRaises(ValueError):
                self.d.admit(*candidate(self.r, proposal, output, amount), 10)
        self.d.admit(*candidate(self.r, t), 11)

    def test_rotation_revokes_pending(self):
        t = self.d.reserve(self.r, 1)
        with self.assertRaises(ValueError):
            self.d.install(self.r.handle,digest("new"),2,[script(33)])
        self.d.install(self.r.handle,self.r.pin,2,[script(33)])
        with self.assertRaises(ValueError):
            self.d.admit(*candidate(self.r, t), 2)
        with self.assertRaises(ValueError):
            self.d.install(self.r.handle,self.r.pin,1,[script(34)])
        new = replace(self.r, epoch=2, invoice="b"*32)
        self.assertEqual(self.d.reserve(new,2).script,script(33))

    def test_duplicate_batch_rolls_back(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.d.install(self.r.handle,self.r.pin,2,[script(34),script(0)])
        self.assertEqual(self.d.reserve(self.r,1).script,script(0))


if __name__ == "__main__":
    unittest.main()
