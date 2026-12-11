"""EspressoVM-01: public layout arithmetic, no script bytes, secrets or signing."""
import json
import math
import sys
import unittest
from collections import Counter

# Upstream 3580b122962cca4089b92ae11cbd0ab1791682c5: docs/tags.md,
# docs/pins.md and the two script_of builders. Fields: named level, first
# length, positions, commitments, pin count OR schedule/joins, expected
# log2 signing trials, reported script bytes, advertised classical bound.
LEVELS = (64, 72, 77, 79, 80, 85, 87, 88, 93, 95)
PINS = (
    (58,9,79,4,15.79,1985,64.09), (57,9,79,4,23.79,1985,72.09),
    (56,8,99,5,28.11,2402,77.42), (56,8,88,6,29.79,2176,79.00),
    (56,9,79,4,31.79,1985,80.09), (55,8,99,5,36.11,2402,85.42),
    (55,8,88,6,37.79,2176,87.00), (55,9,79,4,39.79,1985,88.09),
    (54,8,99,5,44.11,2402,93.42), (55,8,88,6,45.79,2176,95.00),
)
TAGS = (
    (58,8,113,'AllBlCllllf','422',11.46,2686,64),
    (57,8,113,'AllBlCllllf','422',19.46,2686,72),
    (57,9,82,'AllBlClllllf','424',24.90,2036,77),
    (56,8,113,'AlBllCllllf','224',26.99,2686,79),
    (56,8,113,'AllBlCllllf','422',27.46,2686,80),
    (56,9,82,'AllBlClllllf','424',32.90,2036,85),
    (55,8,113,'AlBllCllllf','224',34.99,2686,87),
    (55,8,113,'AllBlCllllf','422',35.46,2686,88),
    (55,9,82,'AllBlClllllf','424',40.90,2036,93),
    (54,8,113,'AlBllCllllf','224',42.99,2686,95),
)
# JB-PQVM-04 saved native receipt at Jurassic revision 5bb43d9c79c4bd6aa658d823585517211b8324c4.
BASELINE = {'reserve':(2758,197), 'assert_A':(2763,201), 'holding':(1660,189),
            'terminal_legacy':(9987,199)}


def number_size(n):
    if type(n) is not int or n < 0:
        raise ValueError('expected nonnegative script number')
    if n <= 16:
        return 1
    return 1 + (n.bit_length() + 8) // 8


class Meter:
    def __init__(self, pool, below):
        self.pool, self.below, self.top = pool, below, 0
        self.size, self.ops = 21 * pool, 0  # twenty-byte commitments + push

    def count(self, n):
        self.size += n
        self.ops += n

    def number(self, n):
        self.size += number_size(n)

    def depth(self, item, remove=False):
        self.number(self.top + self.pool + len(self.below) - 1 - self.below.index(item))
        if remove:
            self.below.remove(item)

    def finish(self, h):
        if self.top or self.pool < 0:
            raise ValueError('bad layout accounting')
        self.count((self.pool + 1) // 2)
        self.size += 15 * h + 35  # gate number pushes and final compressed pubkey
        self.ops += 11 * h + 1
        return self.size, self.ops


def fields(i):
    return [(x, i) for x in ('T','A','H','B','idx')]


def pin_budget(h, n, k):
    below = []
    for i in reversed(range(h)):
        below += ([('tag',i)] if i < k else []) + fields(i)
    m = Meter(n, below)
    for i in range(h):
        m.depth(('idx',i), remove=i >= k); m.count(2); m.pool -= 1; m.top = 1
        m.depth(('H',i)); m.count(3); m.top = 0
        if i < k:
            m.depth(('idx',i), remove=True); m.count(1)
            if i:
                m.number(i); m.count(1)
            m.count(1); m.pool -= 1; m.top = 1
            m.depth(('tag',i), remove=True); m.count(3); m.top = 0
    return m.finish(h)


def tag_events(schedule, joins):
    stack, events, copies = [], [], {}
    for ch in schedule:
        if ch in 'ABCD':
            g = 'ABCD'.index(ch)
            stack += [(g,j) for j in range(2 if joins[g]=='2' else 3)]
            events.append(('tag',g,None))
        elif ch == 'l':
            g,j = stack.pop(); p = sum(t!='tag' for t,_,_ in events)
            copies.setdefault(g,{})[j] = p; events.append(('lookup',g,p))
        elif ch == 'f':
            p = sum(t!='tag' for t,_,_ in events); events.append(('free',None,p))
        else:
            raise ValueError('invalid schedule')
    if stack:
        raise ValueError('unfinished schedule')
    return events, {g:[d[j] for j in sorted(d)] for g,d in copies.items()}


def tag_budget(h, n, schedule, joins):
    events, copies = tag_events(schedule, joins)
    if sum(t!='tag' for t,_,_ in events) != h:
        raise ValueError('position count mismatch')
    below = [('tag',g) for g in sorted(copies)]
    for i in reversed(range(h)):
        below += fields(i)
    m = Meter(n, below)
    for t,g,p in events:
        if t == 'tag':
            for q in copies[g]:
                m.depth(('idx',q), remove=True); m.count(1); m.top += 1
            m.count(3); m.top += 1
            m.count(1); m.pool -= 1
            m.depth(('tag',g), remove=True); m.count(3); m.top -= 1
        else:
            if t == 'free':
                m.depth(('idx',p), remove=True); m.count(1); m.top += 1
            m.count(1); m.pool -= 1
            m.depth(('H',p)); m.count(3); m.top -= 1
    return m.finish(h)


def report():
    rows = []
    for level,p,t in zip(LEVELS,PINS,TAGS,strict=True):
        _,ph,pn,pk,pwork,pbytes,pbound = p
        _,th,tn,sched,joins,twork,tbytes,tbound = t
        psize,pops = pin_budget(ph,pn,pk)
        tsize,tops = tag_budget(th,tn,sched,joins)
        if (psize,pops,tsize,tops) != (pbytes,201,tbytes,201):
            raise AssertionError(f'published budget mismatch at {level}')
        rows.append({'level':level,'pins_bytes':psize,'tags_bytes':tsize,
                     'pins_ops':pops,'tags_ops':tops,
                     'pins_witness_items_excluding_script':1+5*ph+pk,
                     'tags_witness_items_excluding_script':1+5*th+len(joins),
                     'tags_classical_bound_bits':tbound,'pins_classical_bound_bits':pbound,
                     'work_ratio_pins_over_tags':round(2**(pwork-twork),3),
                     'tag_log2_expected_trials':twork,'pin_log2_expected_trials':pwork,
                     'tags_headroom_ops':201-tops,'tags_headroom_bytes':3600-tsize,
                     'append_one_counted_op_fits':tops+1<=201})
    return {'scope':'independent public layout accounting; no consensus execution',
            'upstream_revision':'3580b122962cca4089b92ae11cbd0ab1791682c5',
            'baseline_revision':'5bb43d9c79c4bd6aa658d823585517211b8324c4',
            'layouts_checked':2*len(rows),'rows':rows,
            'baseline':{k:{'bytes':b,'ops':o,'op_headroom':201-o,
                           'script_limit':10000 if k=='terminal_legacy' else 3600,
                           'byte_headroom':(10000 if k=='terminal_legacy' else 3600)-b}
                        for k,(b,o) in BASELINE.items()},
            'native_executions':0,'new_security_proofs':0}


class Tests(unittest.TestCase):
    def test_number_boundaries(self):
        self.assertEqual([number_size(x) for x in (0,1,16,17,127,128,255,256,32767,32768)],
                         [1,1,1,2,2,3,3,3,3,4])

    def test_all_layouts(self):
        r=report(); self.assertEqual(r['layouts_checked'],20)
        self.assertTrue(all(x['tags_ops']==201 and x['pins_ops']==201 for x in r['rows']))

    def test_wrapper(self):
        self.assertFalse(any(x['append_one_counted_op_fits'] for x in report()['rows']))

    def test_items_and_bytes(self):
        self.assertTrue(all(0<x['tags_witness_items_excluding_script']<=100 and
                            0<x['tags_bytes']<=3600 for x in report()['rows']))

    def test_baseline(self):
        self.assertEqual([report()['baseline'][k]['op_headroom'] for k in BASELINE],[4,0,12,2])

    def test_schedule(self):
        with self.assertRaises(ValueError): tag_budget(7,113,'AllBlCllllf','422')
        with self.assertRaises(ValueError): tag_events('A','2')

    def test_expected_work(self):
        r=report()['rows']; self.assertGreater(r[4]['work_ratio_pins_over_tags'],20)
        self.assertTrue(all(x['work_ratio_pins_over_tags']>1 for x in r))

if __name__ == '__main__':
    if sys.argv[1:]==['--test']:
        unittest.main(argv=['budget.py','-v'])
    elif not sys.argv[1:]:
        print(json.dumps(report(),indent=2,sort_keys=True))
    else:
        raise SystemExit('usage: budget.py [--test]')
