//! Check the baseline's product reductions, live permutation and gather sum.
use super::{Circuit,F128,Instance,Proof};
use crate::boolean::{inv,mul};

fn f(x:F128)->u128 {x.lo as u128 ^ ((x.hi as u128)<<64)}
fn line(a:u128,b:u128,x:u128)->u128 {a ^ mul(x,a^b)}

fn eq(point:&[u128])->Vec<u128>{
    let mut e=vec![1];
    for &r in point {
        let n=e.len();
        for i in 0..n {
            let t=mul(e[i],r);
            e[i]^=t;
            e.push(t);
        }
    }
    e
}

pub(super) fn check(c:&Circuit,s:&Instance,p:&Proof,random:&[u128],
    oracle:Option<(&flock_core::circuit::SigmaAssertion,&[F128])>)->bool{
    let mut actual=Vec::new();
    let g=&p.0.wiring.gkr;
    assert_eq!((random.len(),g.layers.len(),g.grinding_nonces.len()),(92,12,91));
    let mut challenges=random.iter().copied();
    let (alpha,beta)=(challenges.next().unwrap(),challenges.next().unwrap());
    let (mut left,mut right)=(f(g.top_lhs),f(g.top_rhs));
    let mut ok=left==right && left!=0;
    let mut point=vec![];
    for (k,layer) in g.layers.iter().enumerate(){
        assert_eq!(layer.rounds.len(),k);
        let lambda=challenges.next().unwrap();
        let mut claim=left ^ mul(lambda,right);
        actual.push(claim);
        for (r,&(one,inf)) in point.iter_mut().zip(&layer.rounds){
            let denom=1 ^ *r;
            ok &= denom!=0;
            let zero=mul(claim ^ mul(*r,f(one)),inv(denom));
            *r=challenges.next().unwrap();
            claim=line(zero,f(one),*r) ^ mul(f(inf),mul(*r,1 ^ *r));
            actual.extend([zero,claim]);
        }
        let [a,b,d,e]=[layer.vl0,layer.vl1,layer.vr0,layer.vr1].map(f);
        let gate=mul(a,b) ^ mul(lambda,mul(d,e));
        actual.push(gate);
        ok &= claim == gate;
        let close=challenges.next().unwrap();
        left=line(a,b,close);
        right=line(d,e,close);
        actual.extend([left,right]);
        point.push(close);
    }
    assert!(challenges.next().is_none());
    let weights=eq(&point);
    let mask=c.live_mask();
    let (mut live,mut id,mut sigma)=(0,0,0);
    assert_eq!(c.sigma().len(),weights.len());
    for (i,&w) in weights.iter().enumerate(){
        if mask.is_live(i){
            live ^= w;
            id ^= mul(w,i as u128);
            sigma ^= mul(w,c.sigma()[i] as u128);
        }
    }
    if let Some((sig,native))=oracle{
        assert_eq!(actual.len(),native.len());
        for (i,(&x,&y)) in actual.iter().zip(native).enumerate(){
            assert!(x==f(y),"GKR checkpoint {i}");
        }
        assert!(point.iter().copied().eq(sig.rho.iter().copied().map(f)));
        assert!(live==f(sig.live_value) && id==f(sig.masked_id_value) && sigma==f(sig.value));
    }
    let tail=mul(beta ^ 1,live) ^ 1;
    ok &= left==(f(g.f_eval) ^ mul(alpha,id) ^ tail);
    ok &= right==(f(g.g_eval) ^ mul(alpha,sigma) ^ tail);
    ok &= g.f_eval==g.g_eval;
    // Baseline has 19 unpruned gate slots followed by contiguous public words.
    assert!(!c.live_slots_packed());
    assert_eq!(c.gathered_slots(),(0..19).collect::<Vec<_>>());
    let slots=eq(&point[7..]);
    let mut sum=0;
    for (i,&v) in p.0.wiring.gather.iter().enumerate(){
        sum ^= mul(slots[i],f(v));
    }
    for (i,&w) in s.public.iter().enumerate(){
        sum ^= mul(weights[(19<<7)+i],f(w));
    }
    ok & (sum==f(g.f_eval))
}
