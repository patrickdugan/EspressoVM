"""Read-only pinned numeric helper comparison. No spend, Core or script execution."""
import hashlib, json, subprocess, sys
from pathlib import Path
REV = '3580b122962cca4089b92ae11cbd0ab1791682c5'
PINS = {'script.py':'14c16855e3444abf1e4c48e3598259b785ef5089',
        'model.py':'ff9c7fb923da782111ce2da0431bfa6c011bee1c'}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def expected(raw):
    if not raw:
        return 0
    v = sum((x & 127 if i == len(raw)-1 else x) * 256**i for i,x in enumerate(raw))
    return -v if raw[-1] & 128 else v

def canonical(raw):
    return not raw or bool(raw[-1] & 127) or (len(raw)>1 and bool(raw[-2]&128))

def main(root):
    require(subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()==REV,'revision')
    app=root/'pqai-btc-everything'/'implementation-app'
    for name,digest in PINS.items():
        raw=(app/'qsb2'/name).read_bytes()
        require(hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==digest,name)
    sys.path.insert(0,str(app))
    from qsb2.script import decode_num, encode_num
    cases=mn=non=0
    for raw in (bytes(0), *(bytes([a]) for a in range(256)), *(i.to_bytes(2,'little') for i in range(65536))):
        v=expected(raw)
        require(decode_num(raw)==v,'decode')
        require(decode_num(encode_num(v))==v,'encode roundtrip')
        require((encode_num(v)==raw)==canonical(raw),'minimality')
        cases+=1
        mn+=canonical(raw)
        non+=not canonical(raw)
    return {'raw_encodings':cases,'minimal':mn,'nonminimal':non,
            'scope':'numeric helper parity only; consensus operand checks outside this replay'}
if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1]).resolve()),indent=2,sort_keys=True))
