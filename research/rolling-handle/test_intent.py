"""Known-answer tests for synthetic wallet intent. No external APIs or transactions."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from handle import Directory, Output, Proposal, Request, WalletIntent
from test_handle import digest, script


def setup(d):
    r = Request("$olive", digest("owner"), 1, "1"*32, 5000)
    d.install(r.handle, r.pin, r.epoch, [script(i) for i in range(3)])
    prior = d.reserve(replace(r, invoice="0"*32), 0)
    t = d.reserve(r, 50)
    # The wallet's own view is fixed independently of the proposal and ticket.
    coins = ((digest("a"), 4000), (digest("b"), 3000))
    i = WalletIntent(r, script(1), coins, Output(script(9), 1850), 200, 500)
    tx = Proposal(t, (digest("a"), digest("b")),
                  (Output(script(1), 5000), Output(script(9), 1850)), "regtest", "BTC")
    return i, tx, prior


def mismatches(i, tx, prior):
    t = tx.ticket
    pay, change = tx.outputs
    for field, value in [
        ("handle", "$other"), ("handle", "$olіve"), ("pin", digest("other")),
        ("sats", 5001), ("sats", 5000.0), ("invoice", "f"*32), ("epoch", 2),
        ("epoch", True), ("asset", "USDC"), ("network", "mainnet")
    ]:
        updated = replace(t, request=replace(t.request, **{field: value}))
        yield "ticket." + field, i, replace(tx, ticket=updated), 60
    yield "expiry", i, replace(tx, ticket=replace(t, expires=651)), 60
    yield "time before reservation", i, tx, 49
    yield "intent expired", i, tx, 500
    yield "ticket expired", replace(i, expires=1000), tx, 650
    yield "prior same-contact ticket", i, replace(tx, ticket=prior), 60
    yield "prior same-contact script", i, replace(tx, ticket=replace(t, script=prior.script)), 60
    yield "independent approval differs", replace(i, recipient_script=prior.script), tx, 60
    yield "proposal network", i, replace(tx, network="mainnet"), 60
    yield "proposal asset", i, replace(tx, asset="USDC"), 60
    yield "unapproved input", i, replace(tx, inputs=(digest("c"), tx.inputs[1])), 60
    yield "missing input", i, replace(tx, inputs=tx.inputs[:1]), 60
    yield "duplicate input", replace(i, coins=(i.coins[0],)*2), replace(tx, inputs=tx.inputs[:1]*2), 60
    yield "fee exceeds cap", replace(i, fee_cap=149), tx, 60
    yield "insufficient funds", replace(i, coins=((digest("a"), 3700), i.coins[1])), tx, 60
    yield "invalid input type", replace(i, coins=((digest("a"), 4000.0), i.coins[1])), tx, 60
    for label, outputs in [
        ("empty", ()), ("omitted change", (pay,)), ("unexpected change", (pay, change, change)),
        ("duplicate recipient", (pay, pay)), ("different order", (change, pay)),
        ("previous destination", (replace(pay, script=prior.script), change)),
        ("unissued destination", (replace(pay, script=script(2)), change)),
        ("wrong recipient amount", (replace(pay, sats=4999), change)),
        ("invalid amount type", (replace(pay, sats=5000.0), change)),
        ("wrong change destination", (pay, replace(change, script=script(8)))),
        ("wrong change amount", (pay, replace(change, sats=1849))),
        ("split change", (pay, replace(change, sats=1000), Output(script(8), 850))),
    ]:
        yield label, i, replace(tx, outputs=outputs), 60
    same = replace(change, script=pay.script)
    yield "overlapping change", replace(i, change=same), replace(tx, outputs=(pay, same)), 60


def receipt():
    db = Directory(":memory:")
    try:
        i, tx, prior = setup(db)
        refusals = 0
        for label, expected, proposal, now in mismatches(i, tx, prior):
            try:
                db.admit(expected, proposal, now)
            except ValueError:
                refusals += 1
            else:
                raise AssertionError("unexpected admission for " + label)
        if db.db.execute("SELECT count(*) FROM admissions").fetchone()[0]:
            raise AssertionError("refusal consumed an input")
        fee = db.admit(i, tx, 60)
        if fee != 150:
            raise AssertionError("wrong fee")
        return {"kind": "synthetic-host-intent-v1", "asset": "BTC", "network": "regtest",
                "case_count": refusals+1, "mismatches_refused": refusals,
                "matching_payment_admitted": 1, "matching_fee_sats": fee,
                "broadcasts": 0, "cryptographic_assurance": "UNVERIFIED"}
    finally:
        db.db.close()


class IntentTest(unittest.TestCase):
    def test_receipt(self):
        pinned = Path(__file__).with_name("intent-receipt.json")
        self.assertEqual(receipt(), json.loads(pinned.read_text(encoding="utf-8")))

    def test_correct_no_change(self):
        d = Directory(":memory:")
        self.addCleanup(d.db.close)
        i, tx, _ = setup(d)
        i = replace(i, coins=((digest("a"), 5200),), change=None)
        tx = replace(tx, inputs=tx.inputs[:1], outputs=tx.outputs[:1])
        self.assertEqual(d.admit(i, tx, 60), 200)

    def test_inputs_reserved_once_even_across_invoices(self):
        d = Directory(":memory:")
        self.addCleanup(d.db.close)
        i, tx, _ = setup(d)
        d.admit(i, tx, 60)
        req = replace(i.request, invoice="2"*32)
        ticket = d.reserve(req, 61)
        i = replace(i, request=req, recipient_script=script(2),
                    coins=((digest("new"), 4000), i.coins[1]))
        tx = replace(tx, ticket=ticket, inputs=(digest("new"), tx.inputs[1]),
                     outputs=(Output(script(2), 5000), i.change))
        with self.assertRaisesRegex(ValueError, "input already admitted"):
            d.admit(i, tx, 62)
        # The failed batch rolls back. A fresh second input allows completion.
        i = replace(i, coins=(i.coins[0], (digest("another"), 3000)))
        tx = replace(tx, inputs=(tx.inputs[0], digest("another")))
        self.assertEqual(d.admit(i, tx, 63), 150)

    def test_one_admission_after_concurrent_retry(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"fixture.db"
            d = Directory(path)
            try:
                i, tx, _ = setup(d)
            finally:
                d.db.close()

            def submit(_):
                other = Directory(path)
                try:
                    return other.admit(i, tx, 60)
                except ValueError:
                    return None
                finally:
                    other.db.close()

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(submit, range(16)))
            self.assertEqual(results.count(150), 1)
            self.assertEqual(results.count(None), 15)


if __name__ == "__main__":
    print(json.dumps(receipt(), indent=2, sort_keys=True))
