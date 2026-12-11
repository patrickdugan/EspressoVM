"""Offline selection-only bytecode comparison using the pinned upstream builder.
Public dummy data only; no keys, transaction, signing, full gate or Core execution.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

REV = '3580b122962cca4089b92ae11cbd0ab1791682c5'
PINS = {
    'p2wsh_tags.py': '61dcf99efeb6b198fe70caf7e94ae91668f31106',
    'model.py': 'ff9c7fb923da782111ce2da0431bfa6c011bee1c',
    'script.py': '14c16855e3444abf1e4c48e3598259b785ef5089',
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def blob(path):
    raw = path.read_bytes()
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def main(upstream, vectors):
    require(subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()==REV, 'upstream revision')
    app = upstream / 'pqai-btc-everything' / 'implementation-app'
    for p, digest in PINS.items():
        require(blob(app/'qsb2'/p)==digest, 'source pin '+p)
    sys.path.insert(0,str(app))
    from qsb2 import p2wsh_tags, model
    from qsb2.script import hash160, encode_num, count_ops

    data = json.loads(vectors.read_bytes())
    profiles = {}
    for l in data['layouts']:
        n,h = l['n'],l['h']
        openings = [f'public dummy selection fixture:{l["id"]}:{i}'.encode() for i in range(n)]
        tags = [hashlib.sha256(o).digest() for o in openings]
        commitments = [hash160(o) for o in openings]
        require(len(set(commitments))==n,'dummy commitment collision')
        script = p2wsh_tags.script_of(commitments,bytes(33),(59,)*h,l['schedule'],l['joins'],gates=False)
        profiles[l['id']] = (l, openings, tags, script,
                             {'id':l['id'],'cases':0,'accepted':0,'rejected':0,
                              'selection_only_bytes':len(script),'selection_only_ops':count_ops(script)})
    for v in data['vectors']:
        l,o,t,script,row = profiles[v['id']]
        witness = [t[i] for i in v['tags']]
        for p in reversed(range(l['h'])):
            witness += [o[v['openings'][p]],encode_num(v['w'][p])]
        # tx is deliberately None: the selection-only script has no signature checks.
        got, _, _ = model.run(script,witness,None,0,0,legacy=False)
        require(got is v['expected'], 'selection model disagreement in '+v['id'])
        row['cases']+=1
        row['accepted' if got else 'rejected']+=1
    rows=[x[-1] for x in profiles.values()]
    return {'evidence_level':'pinned upstream selection-only builder/model replay',
            'upstream_revision':REV,'rows':rows,'cases':sum(x['cases'] for x in rows),
            'accepted':sum(x['accepted'] for x in rows),'rejected':sum(x['rejected'] for x in rows),
            'mismatches':0,'native_executions':0,'full_script_refinement':False}


if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1]).resolve(),Path(sys.argv[2])),indent=2,sort_keys=True))
