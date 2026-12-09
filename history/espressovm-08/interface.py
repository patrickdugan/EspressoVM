"""Offline interface certificate with public dummy constants.

Emits candidate bytes in memory solely to check static structure. Never creates
a spending witness, transaction, signature, keypair, solver, or network call.
Prefix control inputs are symbolic role names, not witness bytes. Guard
success/failure is an abstract premise, not cryptographic verification.
"""
import ast
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REV = '3580b122962cca4089b92ae11cbd0ab1791682c5'
PINS = {
    'research/jb-pqvm-04/hybrid_option_b_dispute.py': '871b27ea94263ba7e5b2a7320d7df5e704d6da2a',
    'research/jb-pqvm-02/dispute_graph.py': '725e529720d477be27eae68892181dc0a85712af',
    'research/espressovm-07/certificate.py': 'bf41ce3ed21bba4ebc41da2a0e1be5ac4f2a500f',
    'research/espressovm-07/receipt.json': 'e3f28a68ada84ed2e2ffb9627075d44854f8845f',
    'research/espressovm-06/receipt.json': '7de55845de53e9bf17c4d48bf4eea7f09b744515',
}
IF, ELSE, ENDIF, TOALT, FROMALT, CSV = 0x63,0x67,0x68,0x6b,0x6c,0xb2
DEFS = [
    ('reserve','reduced_422_n74'), ('reserve','reduced_224_n74'),
    ('reserve','reduced_424_n56'), ('assertion','reduced_422_n74'),
    ('assertion','reduced_224_n74'), ('assertion','reduced_424_n48'),
]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def blob(path):
    raw = path.read_bytes()
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def extract(path, name, scope):
    """Execute only the named pinned pure prefix-builder definition.
    A stub records the old tail interface and returns zero bytes.
    """
    tree = ast.parse(path.read_text())
    defs = [x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == name]
    require(len(defs)==1, 'source function changed')
    unit = ast.Module(body=defs, type_ignores=[])
    exec(compile(unit, str(path), 'exec'), scope)
    return scope[name]


def simulate(prefix, initial, constants, csv_ok, sc, cert):
    """Symbolic prefix interpreter, bottom-first stack; no witness encoding."""
    stack, conditions = list(initial), []
    def pop():
        require(bool(stack), 'symbolic underflow')
        return stack.pop()
    for ins in cert.decode(prefix):
        active = all(conditions)
        if ins.data is None and ins.op == IF:
            if active:
                v = pop()
                require(type(v) is bool, 'symbolic selector type')
                conditions.append(v)
            else:
                conditions.append(False)
        elif ins.data is None and ins.op == ELSE:
            require(bool(conditions), 'else without if')
            conditions[-1] = not conditions[-1]
        elif ins.data is None and ins.op == ENDIF:
            require(bool(conditions), 'endif without if')
            conditions.pop()
        elif not active:
            continue
        elif ins.data is not None:
            require(ins.data in constants, 'unrecognized symbolic constant')
            stack.append(constants[ins.data])
        elif ins.op == sc.OP_SHA256:
            v = pop()
            require(isinstance(v,str) and v.startswith('pre:'), 'symbolic hash input')
            stack.append('hash:'+v[4:])
        elif ins.op == sc.OP_EQUALVERIFY:
            a,b = pop(),pop()
            if a != b:
                return None
        elif ins.op == sc.OP_SWAP:
            require(len(stack)>=2,'swap underflow')
            stack[-2],stack[-1] = stack[-1],stack[-2]
        elif ins.op == sc.OP_ROT:
            require(len(stack)>=3,'rot underflow')
            stack.append(stack.pop(-3))
        elif ins.op == CSV:
            require(bool(stack) and stack[-1]=='delay:6','CSV constant')
            if not csv_ok:
                return None
        elif ins.op == sc.OP_DROP:
            pop()
        else:
            raise ValueError('unexpected prefix opcode')
    require(not conditions, 'unbalanced conditionals')
    return stack


def test_one(wrapper, layout, prior, schema, sc, tags, cert):
    name,n,h,sched,joins = layout
    limits = (59,)*h
    constants = {}
    def token(label,width):
        # Deterministic public dummy bytes. These are not a wallet or keys.
        raw = hashlib.sha256(('espressovm08:'+name+':'+wrapper+':'+label).encode()).digest()
        v = raw[:width] if width<=32 else b'\x02'+raw
        require(v not in constants,'dummy collision')
        constants[v]=label
        return v
    def lock(branch):
        return SimpleNamespace(n=n,D=limits,k=len(joins),
            coms=[token(f'pool:{branch}:{i}',20) for i in range(n)],
            pub=token('key:'+branch,33))
    branches = ('A','B') if wrapper=='reserve' else ('recovery','release')
    locks = {b:lock(b) for b in branches}
    def pk(domain):
        return {f'H{axis}{bit}':token(f'hash:{domain}:{axis}{bit}',32)
                for axis in 'xy' for bit in (0,1)}
    called=[]
    def empty_body(sc_arg,nn,dd,kk,use_altstack_pub,pub=None):
        require(sc_arg is sc and nn==n and dd==limits and kk==len(joins)
                and use_altstack_pub is True and pub is None,'prefix tail interface')
        called.append(True)
        return b''
    scope={'OP_IF':IF,'OP_ELSE':ELSE,'OP_ENDIF':ENDIF,'OP_CSV':CSV,
           '_shared_pqsb_body':empty_body,'POOL_N':n,'POOL_K':len(joins),
           'REAL_P2WSH_LIMITS':limits}
    if wrapper=='reserve':
        make=extract(ROOT/'research/jb-pqvm-04/hybrid_option_b_dispute.py','build_two_choice_root_script',scope)
        bits={'A':(0,0),'B':(0,1)}
        prefix=make(sc,[{'bits':bits[b],'pk':pk(b),'root':locks[b]} for b in branches])
    else:
        make=extract(ROOT/'research/jb-pqvm-02/dispute_graph.py','build_shared_gate_dual_pool_assert_script',scope)
        constants[sc.encode_num(6)]='delay:6'
        prefix=make(sc,pk('assertion'),6,locks['recovery'],locks['release'])
    require(called==[True],'expected one tail interface call')

    # Reuse the pinned standalone checker with its public placeholder key.
    bodies={}
    for b,lock_ in locks.items():
        control=tags.script_of(lock_.coms,cert.PUB,limits,sched,joins,gates=True)
        c=cert.certificate(control,layout,lock_.coms)
        require(c['script_bytes']==prior['script_bytes'] and c['counted_ops']==prior['counted_ops']
                and c['witness_items']==prior['witness_items'],'standalone receipt drift')
        end=cert.push(cert.PUB)+bytes([cert.SIG])
        require(control.endswith(end),'standalone key suffix')
        begin=b''.join(cert.push(x) for x in reversed(lock_.coms))
        require(control.startswith(begin),'standalone pool prefix')
        middle=control[len(begin):-len(end)]
        bodies[b]=middle
        expected=tags.script_of(lock_.coms,lock_.pub,limits,sched,joins,gates=True)
        require(begin+middle+cert.push(lock_.pub)+bytes([cert.SIG])==expected,
                'branch projection mismatch')
    require(bodies[branches[0]]==bodies[branches[1]],'branch tails differ')
    middle=bodies[branches[0]]
    ins=cert.decode(middle)
    require(all(i.data is not None or i.op not in (IF,ELSE,ENDIF,TOALT,FROMALT)
                for i in ins),'middle can touch control/altstack')
    tail=bytes([TOALT])+middle+bytes([FROMALT,cert.SIG])
    candidate=prefix+tail
    decoded=cert.decode(candidate)
    require(decoded[-2].op==FROMALT and decoded[-1].op==cert.SIG,
            'final restore/check structure')
    bcount=len(candidate)
    ocount=sum(i.op>0x60 for i in decoded)
    require(bcount<=3600 and ocount<=201,'candidate resource budget')

    # Body values are inert symbolic labels; simulate only wrapper prefix.
    body=[f'body:{i}' for i in range(prior['witness_items'])]
    ok=bad=paths=0
    def control(branch,extras,csv_ok,should_pass):
        nonlocal ok,bad
        result=simulate(prefix,body+extras,constants,csv_ok,sc,cert)
        require((result is not None)==should_pass,'prefix outcome changed')
        if result is None:
            bad+=1
            return
        expected=body+[f'pool:{branch}:{i}' for i in reversed(range(n))]+['key:'+branch]
        require(result==expected,'prefix did not produce exact interface')
        require(tail[0]==TOALT,'missing key park')
        # TOALTSTACK moves the selected branch key; body is certified not
        # to use altstack. Its final ordinary-signature state is a premise.
        alt=[result.pop()]
        require(result==expected[:-1] and alt==['key:'+branch],'park interface')
        after_body=['ordinary-signature-role']
        after_body.append(alt.pop())
        require(after_body==['ordinary-signature-role','key:'+branch] and not alt,
                'restore interface')
        ok+=1
    if wrapper=='reserve':
        for branch,(x,y) in bits.items():
            paths+=1
            for gx,gy in itertools.product((False,True),repeat=2):
                extras=[f'pre:{branch}:y{y if gy else 1-y}',
                        f'pre:{branch}:x{x if gx else 1-x}',branch=='A']
                control(branch,extras,True,gx and gy)
    else:
        for case in (0,1):
            paths+=1
            for gx,gy in itertools.product((False,True),repeat=2):
                extras=[bool(case),f'pre:assertion:x{case if gx else 1-case}',
                        f'pre:assertion:y{case if gy else 1-case}',True]
                control('recovery',extras,True,gx and gy)
        paths+=1
        for csv_ok in (False,True):
            control('release',[False],csv_ok,csv_ok)
    # Branch prefix counts come from prior declared witness schema, not
    # from the concrete acceptance of any signature or transaction.
    witness=[{'branch':x['branch'],'items':x['total_items_excluding_script']}
             for x in schema if x['wrapper']==wrapper and x['n']==n and joins in x['id']]
    require(len(witness)==2,'schema row mismatch')
    expected_extra={'A':3,'B':3,'recovery':4,'release':1}
    require(all(x['items']==len(body)+expected_extra[x['branch']] for x in witness),
            'witness count mismatch')
    return {'wrapper':wrapper,'layout':name,'pool':n,'positions':h,'bytes':bcount,
            'ops':ocount,'byte_headroom':3600-bcount,'op_headroom':201-ocount,
            'branch_paths':paths,'positive_prefix_controls':ok,'negative_prefix_controls':bad,
            'branch_projections':len(branches),'witness_items':witness}


def main(upstream):
    for path,digest in PINS.items():
        require(blob(ROOT/path)==digest,'local source pin '+path)
    require(subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()==REV,
            'upstream revision')
    app=upstream/'pqai-btc-everything'/'implementation-app'
    for path,digest in {'qsb2/p2wsh_tags.py':'61dcf99efeb6b198fe70caf7e94ae91668f31106',
                        'qsb2/script.py':'14c16855e3444abf1e4c48e3598259b785ef5089'}.items():
        require(blob(app/path)==digest,'upstream pin '+path)
    sys.path.insert(0,str(HERE.parent/'espressovm-07'))
    sys.path.insert(0,str(app))
    import certificate as cert
    from qsb2 import script as sc, p2wsh_tags as tags
    old=json.loads((HERE.parent/'espressovm-07'/'receipt.json').read_text())
    schema=json.loads((HERE.parent/'espressovm-06'/'receipt.json').read_text())['witness_schema']
    layouts={x[0]:x for x in cert.LAYOUTS}
    prior={x['name']:x for x in old['layouts']}
    rows=[test_one(w,layouts[id_],prior[id_],schema,sc,tags,cert) for w,id_ in DEFS]
    totals={'wrappers':len(rows)}
    for field in ('branch_paths','positive_prefix_controls','negative_prefix_controls','branch_projections'):
        totals[field]=sum(x[field] for x in rows)
    report={'schema':'espressovm08-v1','evidence':'expected static interface and resource contract',
            'source_revision':'f9514778c06dbbf51660067cc4f05dda561d2ec6',
            'rows':rows,'totals':totals,'native_candidate_executions':0,'cryptographic_qualifications':0}
    expected=json.loads((HERE/'expected.json').read_text())
    require(report==expected,'independent resource/interface receipt mismatch')
    return report


if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1]).resolve()),indent=2))
