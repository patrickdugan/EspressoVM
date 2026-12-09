"""Resource-only audit of two-branch wrappers; no signing or Script execution."""
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'espressovm-01' if (HERE.parent / 'espressovm-01').is_dir() else HERE.parent / 'espressovm01'))
from budget import PINS, TAGS, LEVELS, pin_budget, tag_budget

# Branch prefixes include inactive branches. Two extra operations move
# the selected public key to/from altstack in the shared tail.
WRAPPERS = {'reserve': (143, 11), 'assertion': (148, 15)}
SHAPES = (
    ('pins_9_4', 9, 4, None),
    ('pins_8_5', 8, 5, None),
    ('pins_8_6', 8, 6, None),
    ('tags_8_422', 8, 'AllBlCllllf', '422'),
    ('tags_8_224', 8, 'AlBllCllllf', '224'),
    ('tags_9_424', 9, 'AllBlClllllf', '424'),
)


def wrapped(n, standalone, wrapper):
    b, o = standalone
    prefix_b, prefix_o = WRAPPERS[wrapper]
    # Additional branch's commitments and compressed key; two altstack ops.
    return b + 21*n + 34 + 2 + prefix_b, o + 2 + prefix_o


def fits(b, o):
    return b <= 3600 and o <= 201


def audit():
    published = []
    for family, rows in (('pins', PINS), ('tags', TAGS)):
        for level, row in zip(LEVELS, rows, strict=True):
            n = row[2]
            standalone = (row[-2], 201)
            for name in WRAPPERS:
                b, o = wrapped(n, standalone, name)
                published.append(dict(family=family, level=level, wrapper=name,
                                      bytes=b, ops=o, fits=fits(b,o)))
    envelope = []
    for label, h, spec, joins in SHAPES:
        minimum = h + (spec if joins is None else len(joins))
        for name in WRAPPERS:
            feasible = []
            for n in range(minimum, 128):
                stand = pin_budget(h,n,spec) if joins is None else tag_budget(h,n,spec,joins)
                b, o = wrapped(n,stand,name)
                if fits(b,o):
                    feasible.append(n)
            envelope.append(dict(shape=label, wrapper=name, examined=128-minimum,
                                 feasible_count=len(feasible), min_pool=min(feasible,default=None),
                                 max_pool=max(feasible,default=None)))
    return dict(evidence='arithmetic necessary conditions only',
                source_revision='c1c6ff9e10a8f96373255d9dd77b52a09b012f40',
                upstream_revision='3580b122962cca4089b92ae11cbd0ab1791682c5',
                baseline={name: list(wrapped(54,pin_budget(8,54,6),name)) for name in WRAPPERS},
                published=published, envelope=envelope,
                published_fit_count=sum(r['fits'] for r in published),
                examined=sum(r['examined'] for r in envelope),
                resource_feasible=sum(r['feasible_count'] for r in envelope),
                native_executions=0, security_qualified=0)


class Tests(unittest.TestCase):
    def test_baseline(self):
        self.assertEqual(audit()['baseline'], {'reserve':[2758,197], 'assertion':[2763,201]})

    def test_published(self):
        r = audit()
        self.assertEqual(len(r['published']),40)
        self.assertTrue(all(x['bytes']>3600 and x['ops']>201 for x in r['published']))

    def test_wrappers(self):
        for n in (54,79,82,113):
            b,o=wrapped(n,(2000,201),'reserve')
            self.assertEqual(wrapped(n,(2000,201),'assertion'),(b+5,o+4))

    def test_boundary(self):
        self.assertTrue(fits(3600,201))
        self.assertFalse(fits(3601,201))
        self.assertFalse(fits(3600,202))

    def test_envelope(self):
        rows=audit()['envelope']
        self.assertEqual(len(rows),12)
        self.assertEqual([r['max_pool'] for r in rows], [53,45,73,65,62,54,74,74,74,74,56,48])

    def test_scope(self):
        r=audit()
        self.assertEqual(r['security_qualified'],0)
        self.assertEqual(r['native_executions'],0)


if __name__ == '__main__':
    if sys.argv[1:]==['--test']:
        unittest.main(argv=['frontier.py','-v'])
    elif not sys.argv[1:]:
        print(json.dumps(audit(),indent=2,sort_keys=True))
    else:
        raise SystemExit('usage: frontier.py [--test]')
