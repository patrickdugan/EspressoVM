#!/usr/bin/env python3
"""Check emitted gateful bytecode, fixed-depth margins and stack effects.

This static certificate constructs no spending witness and executes no Script.
Core semantics are recorded by the separate native boundary probes.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REV = '3580b122962cca4089b92ae11cbd0ab1791682c5'
APP = 'pqai-btc-everything/implementation-app'
PINS = {
    'qsb2/p2wsh_tags.py': '61dcf99efeb6b198fe70caf7e94ae91668f31106',
    'qsb2/script.py': '14c16855e3444abf1e4c48e3598259b785ef5089',
}
DROP2, DUP2, DUP3, DROP, OVER, PICK, ROLL = 0x6d, 0x6e, 0x6f, 0x75, 0x78, 0x79, 0x7a
SIZE, EQUAL, ABS, ADD, SUB, RIPEMD, HASH, SEP, SIG, SIGV = (
    0x82, 0x88, 0x90, 0x93, 0x94, 0xa6, 0xa9, 0xab, 0xac, 0xad)
PUB = bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
LAYOUTS = [
    ('reduced_422_n74', 74, 8, 'AllBlCllllf', '422'),
    ('reduced_224_n74', 74, 8, 'AlBllCllllf', '224'),
    ('reduced_424_n48', 48, 9, 'AllBlClllllf', '424'),
    ('reduced_424_n56', 56, 9, 'AllBlClllllf', '424'),
    ('published_422_n113', 113, 8, 'AllBlCllllf', '422'),
    ('published_224_n113', 113, 8, 'AlBllCllllf', '224'),
    ('published_424_n82', 82, 9, 'AllBlClllllf', '424'),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(v):
    if v == 0:
        return b''
    out = abs(v).to_bytes((abs(v).bit_length() + 7) // 8, 'little')
    if out[-1] & 128:
        return out + bytes([128 if v < 0 else 0])
    return out[:-1] + bytes([out[-1] | (128 if v < 0 else 0)])


def integer(raw):
    require(len(raw) <= 4, 'numeric operand exceeds four bytes')
    if not raw:
        return 0
    mag = int.from_bytes(raw[:-1] + bytes([raw[-1] & 127]), 'little')
    return -mag if raw[-1] & 128 else mag


def push(raw):
    require(len(raw) <= 75, 'certificate supports direct pushes only')
    return bytes([len(raw)]) + raw


def pushnum(v):
    return bytes([0x50 + v]) if 1 <= v <= 16 else push(number(v))


@dataclass(frozen=True)
class Instruction:
    at: int
    op: int
    data: bytes | None
    raw: bytes


def decode(script):
    """Independent decoder for this builder's exact opcode/push subset."""
    out, at = [], 0
    while at < len(script):
        start, op = at, script[at]
        at += 1
        data = None
        if op <= 75:
            require(at + op <= len(script), 'truncated direct push')
            data = script[at:at + op]
            at += op
        elif op == 0x4f:
            data = b'\x81'
        elif 0x51 <= op <= 0x60:
            data = number(op - 0x50)
        else:
            require(op not in (0x4c, 0x4d, 0x4e), 'unsupported extended push')
        out.append(Instruction(start, op, data, script[start:at]))
    return out


def schedule(text, joins):
    """Derive group copies independently by following the schedule's LIFO."""
    pending, events, groups, position = [], [], {}, 0
    for char in text:
        if char in 'ABCD':
            group = ord(char) - ord('A')
            require(group == len(groups) and group < len(joins), 'group order')
            require(joins[group] in '24', 'this certificate covers joins 2 and 4')
            copies = 2 if joins[group] == '2' else 3
            groups[group] = [None] * copies
            pending.extend((group, i) for i in range(copies))
            events.append(('tag', group))
        elif char == 'l':
            require(pending, 'unmatched group lookup')
            group, copy = pending.pop()
            groups[group][copy] = position
            events.append(('lookup', position))
            position += 1
        elif char == 'f':
            events.append(('free', position))
            position += 1
        else:
            raise ValueError('unknown schedule event')
    require(not pending and len(groups) == len(joins), 'incomplete schedule')
    return events, groups, position


def witness_labels(h, g):
    return ['ordinary'] + [f'tag:{i}' for i in range(g)] + [
        f'{kind}:{i}' for i in reversed(range(h)) for kind in ('T', 'A', 'H', 'B', 'idx')]


def certificate(script, layout, commitments):
    name, n, h, sched, joins = layout
    events, groups, positions = schedule(sched, joins)
    require(positions == h and n > len(events), 'geometry')
    ins, cursor, stack = decode(script), 0, witness_labels(h, len(joins))
    fetches, selections, validated = [], [], set()

    def consume(op=None):
        nonlocal cursor
        require(cursor < len(ins), 'unexpected end of program')
        item = ins[cursor]
        cursor += 1
        if op is not None:
            require(item.op == op and item.data is None, f'opcode mismatch at {item.at}')
        return item

    for j in reversed(range(n)):
        item = consume()
        require(item.data == commitments[j] and len(item.data) == 20, 'commitment push')
        stack.append(f'C:{j}')

    def above():
        originals = [i for i, value in enumerate(stack) if value.startswith('C:')]
        require(originals and originals == list(range(originals[0], originals[-1] + 1)),
                'original block must remain contiguous')
        return len(stack) - 1 - originals[-1], len(originals)

    def fetch(kind, wanted):
        item = consume()
        require(item.data is not None, 'fixed depth is not a push')
        d = integer(item.data)
        require(item.raw == pushnum(d), 'noncanonical fixed-depth instruction')
        op = consume(kind)
        top, pool = above()
        require(0 <= d < len(stack) and stack[-1 - d] == wanted, 'fixed fetch target')
        margin = d - n - top
        if kind == ROLL:
            require(margin >= 0, 'fixed ROLL can touch original block')
            stack.append(stack.pop(-1 - d))
        else:
            stack.append(stack[-1 - d])
        fetches.append(dict(offset=item.at, opcode_offset=op.at,
                            kind='ROLL' if kind == ROLL else 'PICK', field=wanted,
                            depth=d, above=top, remaining=pool, initial_pool_margin=margin))

    def normalize(values):
        return ['C' if x.startswith('C:') else x for x in values]

    def variable(wanted):
        item = consume(ROLL)
        require(stack.pop() == wanted, 'variable index field')
        top, pool = above()
        pending = stack[len(stack) - top:] if top else []
        require(all(x.startswith('idx:') and x in validated for x in pending),
                'pending entries lack arithmetic operand checks')
        reference = None
        for d in range(top, top + pool):
            candidate = list(stack)
            require(candidate.pop(-1 - d).startswith('C:'), 'in-pool rank misses original')
            candidate.append('taken')
            shape = normalize(candidate)
            if reference is None:
                reference = shape
            require(shape == reference, 'in-pool selections change residual shape')
        stack.pop(-1 - top)
        stack.append('taken')
        selections.append(dict(offset=item.at, argument=wanted, above=top,
                               remaining=pool, checked_pool_ranks=pool))

    for kind, event in events:
        if kind == 'tag':
            copied = [f'idx:{p}' for p in groups[event]]
            for label in copied:
                fetch(ROLL, label)
            ops = [DUP2, SUB, ABS] if joins[event] == '2' else [DUP3, SUB, SUB]
            for op in ops:
                consume(op)
                if op in (DUP2, DUP3):
                    stack.extend(stack[-(2 if op == DUP2 else 3):])
                else:
                    operands = [stack.pop() for _ in range(2 if op == SUB else 1)]
                    for operand in operands:
                        require(operand.startswith(('idx:', 'expr:')), 'join operand shape')
                        if operand.startswith('idx:'):
                            validated.add(operand)
                    stack.append(f'expr:{event}')
            require(set(copied) <= validated, 'some saved number was never checked')
            variable(f'expr:{event}')
            fetch(ROLL, f'tag:{event}')
            consume(RIPEMD)
        else:
            if kind == 'free':
                fetch(ROLL, f'idx:{event}')
            variable(f'idx:{event}')
            fetch(PICK, f'H:{event}')
            consume(HASH)
        consume(EQUAL)
        require(stack[-2] == 'taken', 'digest comparison misses selected entry')
        stack.pop()
        stack.pop()

    cleanup_at = ins[cursor].at
    left = n - h - len(joins)
    for op, count in [(DROP2, left // 2), (DROP, left % 2)]:
        for _ in range(count):
            consume(op)
            for _ in range(2 if op == DROP2 else 1):
                require(stack.pop().startswith('C:'), 'cleanup takes witness field')
    expected = ['ordinary'] + [f'{kind}:{i}' for i in reversed(range(h))
                              for kind in ('T', 'A', 'H', 'B')]
    require(stack == expected, 'gate-entry field correspondence')
    prefix_end = ins[cursor].at
    gate = bytes([OVER]) + pushnum(3) + bytes([PICK, SIGV]) + pushnum(3) + bytes(
        [PICK, SIZE]) + pushnum(59) + bytes([EQUAL, OVER, SIGV, SEP, SIGV, SIGV])
    require(script[prefix_end:] == gate * h + push(PUB) + bytes([SIG]), 'gate suffix bytes')
    effects = {DROP2: -2, DUP2: 2, DUP3: 3, DROP: -1, OVER: 1, PICK: 0,
               ROLL: -1, SIZE: 1, EQUAL: -2, ABS: 0, SUB: -1, RIPEMD: 0,
               HASH: 0, SEP: 0, SIG: -1, SIGV: -2}
    net = sum(1 if item.data is not None else effects[item.op] for item in ins)
    require(net == -5 * h - len(joins), 'whole-script net stack effect')
    return dict(name=name, n=n, h=h, schedule=sched, joins=joins,
                script_sha256=hashlib.sha256(script).hexdigest(), script_bytes=len(script),
                counted_ops=sum(x.op > 0x60 for x in ins), witness_items=1 + 5*h + len(joins),
                net_stack_effect=net, cleanup_offset=cleanup_at, cleanup_items=left,
                gate_offset=prefix_end, fixed_fetches=fetches, variable_selections=selections)


def certificate_mutations(script, cert, layout, commitments):
    first = cert['fixed_fetches'][0]
    raw = decode(script[first['offset']:])[0].raw
    changed_depth = script[:first['offset']] + pushnum(first['depth'] - 1) + script[first['offset'] + len(raw):]
    hash_at = next(x.at for x in decode(script) if x.op == RIPEMD)
    sig_at = next(x.at for x in decode(script) if x.at >= cert['gate_offset'] and x.op == SIGV)
    mutations = {'fixed_depth': changed_depth}
    for name, at, op in [
        ('variable_roll_to_pick', cert['variable_selections'][0]['offset'], PICK),
        ('wrong_tag_hash', hash_at, HASH),
        ('short_cleanup', cert['cleanup_offset'], DROP),
        ('weakened_signature_opcode', sig_at, SIG),
    ]:
        mutations[name] = script[:at] + bytes([op]) + script[at + 1:]
    outcomes = {}
    for name, changed in mutations.items():
        try:
            certificate(changed, layout, commitments)
        except ValueError as exc:
            outcomes[name] = str(exc)
        else:
            raise ValueError(f'certificate accepted mutation {name}')
    return outcomes


def main(root):
    root = root.resolve()
    observed = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
    require(observed == REV, 'upstream revision mismatch')
    subprocess.run(['git', '-C', str(root), 'diff', '--exit-code', 'HEAD', '--', f'{APP}/qsb2'],
                   check=True, stdout=subprocess.DEVNULL)
    for path, expected in PINS.items():
        raw = (root / APP / path).read_bytes()
        actual = hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()
        require(actual == expected, f'upstream blob mismatch: {path}')
    sys.path.insert(0, str(root / APP))
    from qsb2 import p2wsh_tags
    rows = []
    for layout in LAYOUTS:
        name, n, h, sched, joins = layout
        commitments = [hashlib.sha256(
            f'EspressoVM07 public commitment {name} entry {j}'.encode()).digest()[:20] for j in range(n)]
        script = p2wsh_tags.script_of(commitments, PUB, (59,) * h, sched, joins, gates=True)
        cert = certificate(script, layout, commitments)
        cert['certificate_mutations_rejected'] = certificate_mutations(script, cert, layout, commitments)
        rows.append(cert)
    return dict(tranche='EspressoVM-07', upstream_revision=REV, source_blobs=PINS,
                scope='static emitted-byte structure, fixed depths and stack effects',
                concrete_witness_fixture="omitted_after_automatic_filter_block",
                full_ecdsa_verification=False, full_interpreter_refinement=False,
                shared_wrapper_compiled=False, newly_qualified_layouts=0,
                totals=dict(layouts=len(rows),
                            fixed_fetches=sum(len(x['fixed_fetches']) for x in rows),
                            fixed_rolls=sum(sum(f['kind'] == 'ROLL' for f in x['fixed_fetches']) for x in rows),
                            in_pool_rank_shapes=sum(sum(v['checked_pool_ranks'] for v in x['variable_selections']) for x in rows),
                            certificate_mutations_rejected=5 * len(rows)), layouts=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('upstream', type=Path)
    parser.add_argument('--check', type=Path, help='require byte-identical aggregate receipt')
    args = parser.parse_args()
    result = main(args.upstream)
    output = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.check:
        require(output == args.check.read_text(), 'receipt replay mismatch')
    print(output, end='')
