//! Clear Boolean differential. Values, payloads and expected challenges stay in RAM.
use super::{F128,Op,local::RecordingChallenger,FsChallenger,DOMAIN};
use crate::boolean::xof;

fn scalar(w:F128)->u128 {
    (w.lo as u128) ^ ((w.hi as u128)<<64)
}

fn header(s:&mut Vec<u8>, op:u8, kind:u8, n:usize){
    s.extend([op,kind,0,0,0,0,0,0]);
    s.extend((n as u64).to_le_bytes());
}

fn bytes(s:&mut Vec<u8>, op:u8, b:&[u8]){
    header(s,op,0,b.len());
    s.extend(b);
    s.resize(s.len().next_multiple_of(16),0);
}

struct Reader<'a> {
    values:std::slice::Iter<'a,F128>,
    data:std::slice::Iter<'a,Vec<u8>>,
    expected:std::slice::Iter<'a,F128>,
    squeezes:usize,
    nonces:usize,
    targets:usize,
    wiring:Vec<u128>,
}

impl Reader<'_>{
    fn stream(&mut self,domain:&[u8],ops:&[Op],seed:&[u128])->Vec<u128>{
        let mut s=vec![];
        bytes(&mut s,1,domain);
        let mut challenges=vec![];
        let mut joins=vec![];
        let mut bind=seed.to_vec().into_iter();
        for (i,op) in ops.iter().enumerate(){
            match op {
                Op::Label(label)=>bytes(&mut s,2,label),
                Op::ObserveBytes(_)=>{
                    let b=self.data.next().unwrap();
                    assert_eq!(*op,Op::ObserveBytes(b.len()));
                    bytes(&mut s,5,b);
                }
                Op::ObserveScalar|Op::ObserveSlice(_)=>{
                    let (k,n)=if let Op::ObserveSlice(n)=op {(2,*n)} else {(1,1)};
                    header(&mut s,3,k,n);
                    for _ in 0..n {
                        let w=scalar(*self.values.next().unwrap());
                        if let Some(x)=bind.next(){assert!(x==w,"seed or join")}
                        s.extend(w.to_le_bytes());
                    }
                }
                Op::LegacyPow{bits}=>{
                    self.nonces+=1;
                    let b=self.data.next().unwrap();
                    let mut pre=xof(&s,32);
                    pre.extend(&b[..8]);
                    pre.resize(64,0);
                    let hash=xof(&pre,32);
                    let top=u64::from_be_bytes(hash[..8].try_into().unwrap());
                    if *bits==u32::MAX {
                        self.targets+=1;
                        assert!(top<u64::from_le_bytes(b[8..].try_into().unwrap()));
                    } else if *bits==0 {
                        assert!(b==&[0;8]);
                    } else {
                        assert!(top.leading_zeros()>=*bits);
                    }
                    bytes(&mut s,5,&b[..8]);
                }
                Op::SqueezeScalar|Op::SqueezeSlice(_)=>{
                    let (k,n)=if let Op::SqueezeSlice(n)=op {(2,*n)} else {(1,1)};
                    header(&mut s,4,k,n);
                    let out=xof(&s,16*n);
                    self.squeezes+=1;
                    for block in out.chunks_exact(16) {
                        let w=u128::from_le_bytes(block.try_into().unwrap());
                        assert!(w==scalar(*self.expected.next().unwrap()),"squeeze mismatch at op {i}");
                        challenges.push(w);
                    }
                }
                Op::Forked{label,ops:child}=>{
                    let out=self.stream(label,child,&challenges[challenges.len()-2..]);
                    if out.len()==2 {
                        assert_eq!(label,b"flock-par-wiring-v1");
                        assert!(matches!(&child[child.len()-2..],[Op::ObserveScalar,Op::ObserveScalar]));
                        self.wiring=out;
                        continue;
                    }
                    let end=out.len()-2;
                    joins.push(out[end..].to_vec());
                    if label==b"flock-par-wiring-v1" {
                        self.wiring=out[..end].to_vec();
                    }
                }
                Op::Merge{fork}=>{
                    assert!(bind.next().is_none());
                    bind=joins[*fork].clone().into_iter();
                }
                Op::Pow{..}=>panic!("unexpected duplex profile"),
            }
        }
        assert!(bind.next().is_none());
        challenges
    }
}

pub(super) fn check(tape:&RecordingChallenger<FsChallenger>)->Vec<u128>{
    let mut r=Reader{values:tape.values().iter(),data:tape.payloads().iter(),
        expected:tape.challenges().iter(),squeezes:0,nonces:0,targets:0,wiring:vec![]};
    r.stream(DOMAIN,tape.shape().ops(),&[]);
    assert!(r.values.next().is_none() && r.data.next().is_none() && r.expected.next().is_none());
    eprintln!("PQGC06 replay squeezes={} challenge_words={} nonce_checks={} exact_targets={} wiring_words={}",
        r.squeezes,tape.challenges().len(),r.nonces,r.targets,r.wiring.len());
    r.wiring
}
