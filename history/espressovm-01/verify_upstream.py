"""Check independent resource counts against pinned upstream builders and saved evidence."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from budget import BASELINE, LEVELS, PINS, TAGS, report

REV = '3580b122962cca4089b92ae11cbd0ab1791682c5'
PINS_BLOB = '49720c50fe0261c9f2df075088a674d1f8ed089e'
TAGS_BLOB = '61dcf99efeb6b198fe70caf7e94ae91668f31106'
SCRIPT_BLOB = '14c16855e3444abf1e4c48e3598259b785ef5089'
BASELINE_BLOB = 'f32c000c948db4d06ed2cfe02fd0f8d26236715c'


def blob(path):
    data = path.read_bytes()
    return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()


def require(cond, label):
    if not cond:
        raise ValueError(label)


def verify(upstream):
    upstream = upstream.resolve()
    require(subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()==REV,'upstream revision')
    app = upstream/'pqai-btc-everything'/'implementation-app'
    for filename, digest in [('p2wsh_pins.py',PINS_BLOB),('p2wsh_tags.py',TAGS_BLOB),('script.py',SCRIPT_BLOB)]:
        require(blob(app/'qsb2'/filename)==digest,filename)
    sys.path.insert(0,str(app))
    from qsb2 import p2wsh_pins, p2wsh_tags
    from qsb2.script import count_ops
    require(set(p2wsh_pins.LEVELS)==set(p2wsh_tags.LEVELS)==set(LEVELS),'level sets')
    pub = bytes([2])+bytes(32)  # length-only dummy; never used for a spend
    rows = []
    for r,p,t in zip(report()['rows'],PINS,TAGS,strict=True):
        l = r['level']
        pd,pn,pk = p2wsh_pins.LEVELS[l]
        td,tn,sched,joins,cap = p2wsh_tags.LEVELS[l]
        require((pd[0],len(pd),pn,pk)==p[:4],f'pins geometry {l}')
        require((td[0],len(td),tn,sched,joins)==t[:5],f'tags geometry {l}')
        for family,n,builder,args in [('pins',pn,p2wsh_pins.script_of,(pd,pk)),('tags',tn,p2wsh_tags.script_of,(td,sched,joins))]:
            # Public dummy commitments, no valid transaction or secret.
            s = builder([i.to_bytes(20,'big') for i in range(n)],pub,*args)
            observed = (len(s),count_ops(s))
            require(observed==(r[family+'_bytes'],r[family+'_ops']),f'{family} {l} resource mismatch')
            rows.append({'level':l,'family':family,'bytes':observed[0],'ops':observed[1]})
    base = Path(__file__).resolve().parent.parent/'jb-pqvm-04'/'local-core31-receipt.json'
    require(blob(base)==BASELINE_BLOB,'baseline receipt pin')
    j=json.loads(base.read_bytes())
    budgets=j['suites']['hybrid_option_b_dispute']['script_budgets']
    for local, remote in [('reserve','u_reserve'),('assert_A','u_assert_A'),('holding','u_safe_p2wsh'),('terminal_legacy','u_vault_legacy')]:
        require((budgets[remote+'_bytes'],budgets[remote+'_ops'])==BASELINE[local],local)
    return {'upstream_revision':REV,'checked_layouts':rows,'baseline_receipt_checked':True,
            'scope':'builder resource counts only; no spending or security proof'}


if __name__ == '__main__':
    print(json.dumps(verify(Path(sys.argv[1])),indent=2,sort_keys=True))
