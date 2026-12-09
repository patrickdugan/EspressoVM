"""Host-owned holding-output policy checks; synthetic fixtures only in local tests."""
from dataclasses import dataclass
import hashlib
import itertools
import json
import sys
import unittest


@dataclass(frozen=True)
class Domain:
    outpoint: tuple[str, int]
    amount: int
    script: bytes
    commitments: tuple[bytes, ...]

    @property
    def spk(self):
        return b'\x00\x20' + hashlib.sha256(self.script).digest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_domains(domains, other_commitments=()):
    require(len(domains) == 2, 'expected two alternative holding domains')
    require(len({d.outpoint for d in domains}) == 2, 'duplicate holding outpoint')
    require(len({d.spk for d in domains}) == 2, 'duplicate holding script')
    for d in domains:
        require(d.amount > 0 and bool(d.script) and bool(d.commitments), 'invalid domain')
    cs = [c for d in domains for c in d.commitments] + list(other_commitments)
    require(all(isinstance(c, bytes) and len(c) == 20 for c in cs), 'invalid commitment')
    require(len(set(cs)) == len(cs), 'commitment domain overlap')


def validate_payment(domain, inputs, outputs, live_amount, live_spk, expected_amount, expected_spk):
    require(tuple(inputs) == (domain.outpoint,), 'wrong funded input')
    require((live_amount, live_spk) == (domain.amount, domain.spk), 'wrong live holding output')
    require(0 < expected_amount < domain.amount and bool(expected_spk), 'invalid fixed payout')
    require(tuple(outputs) == ((expected_amount, expected_spk),), 'wrong fixed payout')
    return domain.amount - expected_amount


def synthetic_report():
    d = Domain(('A', 0), 285000, b'dummy A', (bytes(20),))
    dest = b'dummy destination'
    accepted = rejected = 0
    for good in itertools.product((False, True), repeat=5):
        inp, amt, spk, value, beneficiary = good
        try:
            fee = validate_payment(d, [d.outpoint if inp else ('B', 0)],
                                   [(250000 if value else 249999, dest if beneficiary else b'other')],
                                   d.amount if amt else d.amount-1, d.spk if spk else b'other', 250000, dest)
        except ValueError:
            require(not all(good), 'honest fixture rejected')
            rejected += 1
        else:
            require(all(good) and fee == 35000, 'nonconforming fixture accepted')
            accepted += 1
    return {'evidence':'synthetic host policy checks', 'valuations':accepted+rejected,
            'accepted':accepted, 'rejected':rejected, 'native_executions':0}


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Domain(('A',0), 285000, b'A', (bytes(20),))
        self.b = Domain(('B',0), 285000, b'B', (b'\x01'*20,))

    def test_fresh_domains(self):
        validate_domains((self.a,self.b), (b'\x02'*20,))

    def test_reused_outpoint(self):
        with self.assertRaisesRegex(ValueError, 'outpoint'):
            validate_domains((self.a,Domain(self.a.outpoint, 285000,b'B',self.b.commitments)))

    def test_reused_script(self):
        with self.assertRaisesRegex(ValueError, 'script'):
            validate_domains((self.a,Domain(self.b.outpoint,285000,self.a.script,self.b.commitments)))

    def test_reused_commitments(self):
        with self.assertRaisesRegex(ValueError, 'overlap'):
            validate_domains((self.a,Domain(self.b.outpoint,285000,b'B',self.a.commitments)))
        with self.assertRaisesRegex(ValueError, 'overlap'):
            validate_domains((self.a,self.b), self.a.commitments)

    def test_missing_domain(self):
        with self.assertRaises(ValueError):
            validate_domains((self.a,))

    def test_exhaustive_payment(self):
        self.assertEqual(synthetic_report()['valuations'],32)
        self.assertEqual(synthetic_report()['accepted'],1)
        self.assertEqual(synthetic_report()['rejected'],31)

    def test_conservation(self):
        for expected in (0,-1,self.a.amount,self.a.amount+1):
            with self.assertRaises(ValueError):
                validate_payment(self.a,[self.a.outpoint],[(expected,b'D')],self.a.amount,self.a.spk,expected,b'D')


if __name__ == '__main__':
    if sys.argv[1:] == ['--test']:
        unittest.main(argv=['holding_policy.py','-v'])
    elif not sys.argv[1:]:
        print(json.dumps(synthetic_report(),indent=2,sort_keys=True))
    else:
        raise SystemExit('usage: holding_policy.py [--test]')
