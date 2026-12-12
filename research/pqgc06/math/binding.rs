//! Lower decoded proof data into the two input streams of the pinned schedule.
//! Dynamic slots can read only already squeezed words, never the native tape.
use super::{Circuit, F128, Proof};
use crate::boolean::mul;

#[derive(Clone, Copy)]
pub(super) enum Input {
    Literal(F128),
    Back(usize),
    Scaled(usize, F128),
}

fn bits(w: F128) -> u128 { w.lo as u128 ^ ((w.hi as u128)<<64) }
impl Input {
    pub(super) fn resolve(self, prior: &[F128]) -> u128 {
        match self {
            Self::Literal(x) => bits(x),
            Self::Back(i) => bits(prior[i]),
            Self::Scaled(i,x) => mul(bits(prior[i]),bits(x)),
        }
    }
}

fn nonce(x: u64) -> Vec<u8> { x.to_le_bytes().to_vec() }

pub(super) fn lower(c: &Circuit, p: &Proof, mut data: Vec<Vec<u8>>, full: bool)
    -> (Vec<Input>, Vec<Vec<u8>>) {
    use Input::*;
    let g = &p.0.wiring.gkr;
    let mask = c.live_mask();
    let live = (0..c.sigma().len()).filter(|&i| mask.is_live(i)).count();
    assert!(live>2);
    let mut first = nonce(g.grinding_nonces[0]);
    first.extend((u64::MAX / (live as u64 - 1)).to_le_bytes());
    data.push(first);
    let mut v = vec![Back(0), Back(1), Literal(g.top_lhs), Literal(g.top_rhs)];
    let pair = |&(one,inf): &(F128,F128)| [Literal(one),Literal(inf)];
    if full {
        for layer in &g.layers {
            v.extend(layer.rounds.iter().flat_map(pair));
            v.extend([layer.vl0,layer.vl1,layer.vr0,layer.vr1].map(Literal));
        }
        v.extend([g.f_eval,g.g_eval,g.s_sigma_eval].map(Literal));
        data.extend(g.grinding_nonces[1..].iter().copied().map(nonce));
    }
    let b = p.0.boolean.as_ref().unwrap();
    let z = &b.zerocheck;
    v.extend(z.round1_ab.iter().chain(&z.round1_c).copied().map(Literal));
    v.extend(z.multilinear_rounds.iter().flat_map(pair));
    v.extend([Literal(z.final_a_eval),Literal(z.final_b_eval)]);
    v.extend(b.lincheck.rounds.iter().flat_map(pair));
    v.extend(b.lincheck.z_partial.iter().copied().map(Literal));
    data.extend(z.grinding_nonces.iter().chain(&b.lincheck.grinding_nonces).copied().map(nonce));
    if !full {
        assert_eq!((v.len(),data.len()),(248,36));
        return (v,data);
    }
    v.extend([Back(94),Back(95)]);

    let open = &p.0.pcs_open;
    for ring in &open.ring_switches {
        v.extend(ring.s_hat_v.iter().copied().map(Literal));
        data.push(nonce(ring.grinding_nonce));
    }
    v.extend(p.0.wiring.gather.iter().copied().map(Literal));
    v.extend(open.merged_rounds.iter().flat_map(pair));
    data.extend(open.batching_nonces.iter().chain(&open.merged_round_nonces).copied().map(nonce));

    let f = &open.frobenius;
    v.extend([Back(190),Back(191)]);
    v.extend(f.values.iter().flatten().chain(&f.group_values).copied().map(Literal));
    v.extend(f.rounds.iter().flat_map(pair));
    v.push(Literal(f.anchor.v));
    v.extend(f.anchor.rounds.iter().flat_map(pair));
    data.push(nonce(f.gamma_grinding_nonce));
    data.extend(f.round_grinding_nonces.iter().chain(&f.anchor.grinding_nonces).copied().map(nonce));

    // Parent resumes while the child digest waits for the final merge.
    v.extend([Literal(open.q_eval), Scaled(242,open.q_eval)]);
    let fast = &open.inner.split().ligerito;
    let mut messages = fast.sumcheck_transcript_f256.iter();
    let mut message = || {
        let m = messages.next().unwrap();
        [m.u_0.c0,m.u_0.c1,m.u_2.c0,m.u_2.c1].map(Literal)
    };
    let mut ood = fast.ood_values.iter().copied();
    let mut batch = fast.claim_batch_grinding_nonces.iter().copied().map(nonce);
    data.push(fast.initial_cap.as_flattened().to_vec());
    v.push(Literal(ood.next().unwrap()));
    data.push(batch.next().unwrap());
    for (level,k) in [6,4,4].into_iter().enumerate() {
        // Initial or consistency message followed by k fold messages.
        for _ in 0..=k { v.extend(message()); }
        if level<2 {
            data.push(fast.recursive_caps[level].as_flattened().to_vec());
            for _ in 0..2 {
                v.push(Literal(ood.next().unwrap()));
                v.extend(message());
                data.push(batch.next().unwrap());
            }
        }
        data.push(nonce(fast.grinding_nonces[level]));
        data.push(nonce(fast.consistency_batch_grinding_nonces[level]));
        data.push(batch.next().unwrap());
    }
    assert!(messages.next().is_none() && ood.next().is_none() && batch.next().is_none());
    v.extend(fast.final_proof.yr.iter().copied().map(Literal));
    v.extend([Back(240),Back(241)]);
    assert_eq!((v.len(),data.len()),(1201,209));
    (v,data)
}
