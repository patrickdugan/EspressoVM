//! Baseline only. Recompute the pin prefix, lincheck rounds and both sparse
//! products by rows. All dimensions, supports and nodes are public constants.
use super::{BlockR1cs, F128, Proof};
use crate::boolean::{bilinear, lagrange, mul, tensor};
use flock_core::{field::PHI_8_TABLE, lincheck::{MatrixAssertion, SkipPoint}};

fn f(x: F128) -> u128 { x.lo as u128 ^ ((x.hi as u128) << 64) }
fn words(xs: &[F128]) -> Vec<u128> { xs.iter().copied().map(f).collect() }

pub(super) fn check(block: &BlockR1cs, a: &MatrixAssertion, p: &Proof, tape: &[F128], native:&[F128]) {
    let b = p.0.boolean.as_ref().unwrap();
    let lc = &b.lincheck;
    let zc = &b.zerocheck;
    let SkipPoint::Phi8(z) = a.z_skip else { panic!("RS only") };
    assert!(a.eta.is_none() && a.zeroed.len() == 1 && a.zeroed[0].is_empty());
    assert_eq!((a.pin_point.len(), a.x_inner_rest.len(), a.rr.len()), (7, 9, 9));
    assert_eq!((lc.rounds.len(), lc.z_partial.len(), a.betas.len()), (9, 64, 1));
    let (alpha, beta) = (f(a.alpha), f(a.betas[0].unwrap()));
    let mut sequence = vec![a.alpha, a.betas[0].unwrap()];
    sequence.extend(a.rr.iter().rev().copied());
    let sites: Vec<_> = tape.windows(sequence.len()).enumerate()
        .filter_map(|(i, w)| (w == sequence.as_slice()).then_some(i)).collect();
    assert_eq!(sites, [128]);
    assert!(a.pin_point==tape[113..120]);
    assert!(a.x_inner_rest[0]==tape[112] && a.x_inner_rest[1..]==tape[120..128]);
    assert!(z==tape[111]);
    let pin = tensor(&[1], &words(&a.pin_point))[..29].iter().fold(0, |v, x| v ^ x);
    assert!(pin == f(a.pin_evals[0].unwrap()));
    let mut target = mul(alpha, f(zc.final_a_eval)) ^ f(zc.final_b_eval) ^ mul(beta, pin);
    for (i,(&(one, inf), &r)) in lc.rounds.iter().zip(a.rr.iter().rev()).enumerate() {
        let x = f(r);
        target ^= f(one) ^ mul(x, target ^ f(inf)) ^ mul(mul(x, x), f(inf));
        assert!(target==f(native[i]),"lincheck round {i}");
    }
    assert!(target == f(a.target));
    let low = lagrange(&words(&PHI_8_TABLE[..64]), f(z));
    assert!(low == words(&a.z_skip.weights(6)));
    let left = tensor(&low, &words(&a.x_inner_rest));
    let right = tensor(&words(&lc.z_partial), &words(&a.rr));
    let (ma, mb) = (&block.a_0.rows, &block.b_0.rows);
    let va = bilinear(ma, &left, &right);
    let vb = bilinear(mb, &left, &right);
    assert!(va==f(a.evals[0].0) && vb==f(a.evals[0].1));
    let term = mul(beta, right[block.const_pin.unwrap()]);
    let matches = |x: u128, y: u128, pin_term: u128| mul(alpha, x) ^ y ^ pin_term == target;
    assert!(matches(va, vb, term));
    assert!(!matches(va, vb ^ 1, term) && !matches(va, vb, term ^ 1));
    let nnz = |rows: &[Vec<usize>]| rows.iter().map(Vec::len).sum::<usize>();
    eprintln!("PQGC06 matrix columns={} nnz_a={} nnz_b={} alpha_index={} rounds=9 pin_rows=29 controls=2",
              right.len(), nnz(ma), nnz(mb), sites[0]);
}

// The flattened tape visits the fork before the parent's zerocheck.
// Seed(2), wiring(92+2), initial(6), outer(9), skip(1), MLV(16),
// alpha and beta(2), lincheck(9), fresh skip(1).
pub(super) fn zero(p:&Proof, tape:&[F128], native:&[F128],
    claims:&flock_core::proof::R1csClaim) {
    use crate::boolean::inv;
    let b=p.0.boolean.as_ref().unwrap();
    let q=&b.zerocheck;
    let phi=words(&PHI_8_TABLE);
    let z=f(tape[111]);
    let mut eq=vec![phi[0xf7],phi[0x53],phi[0xb5]];
    for i in [1,2,4,8] {
        let x=1u128<<i;
        eq.push(mul(x,inv(1^x)));
    }
    eq.extend(words(&tape[102..111]));
    let dot=|weights:&[u128],values:&[F128]|{
        assert_eq!(weights.len(),values.len());
        weights.iter().zip(values).fold(0,|acc,(&w,&x)|acc^mul(w,f(x)))
    };
    let c=dot(&lagrange(&phi[64..128],z),&q.round1_c);
    assert!(c==f(q.final_c_eval) && c==f(claims.c.value));
    // The low 64 evaluations of AB+C vanish on S.
    let weights=lagrange(&phi[..128],z);
    let mut claim=c^dot(&weights[64..],&q.round1_ab)^dot(&weights[64..],&q.round1_c);
    assert!(claim==f(native[0]));
    for (i,&(one,inf)) in q.multilinear_rounds.iter().enumerate() {
        let x=f(tape[112+i]);
        assert!(eq[i]!=1);
        let zero=mul(claim^mul(eq[i],f(one)),inv(1^eq[i]));
        claim=zero^mul(x,zero^f(one)^mul(1^x,f(inf)));
        assert!(zero==f(native[1+2*i]) && claim==f(native[2+2*i]),"zerocheck {i}");
    }
    assert!(claim==mul(f(q.final_a_eval),f(q.final_b_eval)));
    let fresh=f(tape[139]);
    let ab=dot(&lagrange(&phi[..64],fresh),&b.lincheck.z_partial);
    assert!(ab==f(claims.ab.value));
    let mut rr=words(&tape[130..139]);
    rr.reverse();
    let mut point=vec![rr[0]];
    point.extend(words(&tape[113..120]));
    point.extend_from_slice(&rr[1..]);
    for (claim,skip,expected) in [(&claims.c,z,eq),(&claims.ab,fresh,point)]{
        let SkipPoint::Phi8(s)=claim.point.z_skip else {panic!("RS only")};
        assert!(f(s)==skip);
        let mut full=words(&claim.point.x_inner_rest);
        full.extend(words(&claim.point.x_outer));
        assert!(full==expected);
    }
    eprintln!("PQGC06 zerocheck rounds=16 checkpoints=33 openings=2");
}

// The merged PCS consumes two ring switches and 19 direct claims.
// Its assist output v is still a native input to this differential.
pub(super) fn merged(p:&Proof,tape:&[F128],native:&[F128],
    claims:&flock_core::proof::R1csClaim){
    let open=&p.0.pcs_open;
    let nodes=words(&PHI_8_TABLE[..64]);
    let mut target=0;
    for (i,claim) in [&claims.ab,&claims.c].into_iter().enumerate(){
        let v=words(&open.ring_switches[i].s_hat_v);
        assert_eq!(v.len(),128);
        let SkipPoint::Phi8(z)=claim.point.z_skip else {panic!("RS only")};
        let weights=tensor(&lagrange(&nodes,f(z)),&words(&claim.point.x_inner_rest));
        let mut check=0;
        let mut transposed=[0u128;128];
        for (j,&x) in v.iter().enumerate(){
            check^=mul(x,weights[j]);
            for (k,y) in transposed.iter_mut().enumerate(){
                *y^=((x>>k)&1)<<j;
            }
        }
        assert!(check==f(claim.value));
        let r=tensor(&[1],&words(&tape[140+7*i..147+7*i]));
        let rs=r.into_iter().zip(transposed).fold(0,|s,(w,x)|s^mul(w,x));
        assert!(rs==f(native[i]),"ring switch {i}");
        target^=mul(rs,f(tape[154+i]));
    }
    for (i,&x) in p.0.wiring.gather.iter().enumerate(){
        target^=mul(f(tape[156+i]),f(x));
    }
    assert!(target==f(native[2]));
    assert_eq!(open.merged_rounds.len(),15);
    for (i,&(one,inf)) in open.merged_rounds.iter().enumerate(){
        let x=f(tape[175+i]);
        target^=f(one)^mul(x,target^mul(1^x,f(inf)));
        assert!(target==f(native[3+i]),"merged {i}");
    }
    assert!(target==mul(f(open.q_eval),f(native[18])));
    eprintln!("PQGC06 ring_switch=2 direct=19 merged=15 native_assist=true");
}
