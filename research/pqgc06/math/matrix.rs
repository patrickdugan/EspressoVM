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
    assert_eq!(sites.len(), 1);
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
