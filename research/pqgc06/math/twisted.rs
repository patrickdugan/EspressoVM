//! Fixed Fast m=22. The assist child occupies flattened challenge indices
//! 192..240, after the two parent seed squeezes. Closing digests are separate.
use super::{Circuit, F128, Proof};
use crate::boolean::{mul, tensor, assist::{boundary, coefficients, columns, dot, eq, orbit, prefix}};
use flock_core::proof::R1csClaim;

fn f(x: F128) -> u128 { x.lo as u128 | ((x.hi as u128) << 64) }

fn folds(mut value: u128, messages: &[(F128,F128)], r: &[u128]) -> Vec<u128> {
    assert_eq!(messages.len(), r.len());
    messages.iter().zip(r).map(|(&(one,inf),&x)| {
        value ^= f(one) ^ mul(x, value ^ mul(1^x, f(inf)));
        value
    }).collect()
}

pub(super) fn check(p: &Proof, tape: &[F128], native: &[F128], claims: &R1csClaim,
                    circuit: &Circuit, heights: &[u64], wiring: &[u128]) -> u128 {
    let mp = &p.0.pcs_open.frobenius;
    let t: Vec<_> = tape.iter().copied().map(f).collect();
    let mut observed = Vec::new();
    let heights: Vec<_> = heights.iter().map(|&h| h as usize).collect();
    assert_eq!(heights.len(), 256);
    assert!(heights[..221].iter().all(|&h| h==29) && heights[221..].iter().all(|&h| h==0));
    assert_eq!(wiring.len(), 92);
    let dense = heights.iter().sum::<usize>();

    // Each Phi_i maps basis bit k to gamma_i * eq(r_i,k).
    let mut total = f(mp.group_values[0]);
    let mut rows = Vec::new();
    let mut cols = Vec::new();
    for (i,claim) in [&claims.ab,&claims.c].into_iter().enumerate() {
        let images: Vec<_> = tensor(&[1], &t[140+7*i..147+7*i]).into_iter()
            .map(|w| mul(w,t[154+i])).collect();
        let coeff = coefficients(&images);
        for (j,&v) in mp.values[i].iter().enumerate() {
            let mut x = f(v);
            for _ in 0..j { x = mul(x,x); }
            total ^= mul(x,coeff[j]);
        }
        observed.extend(coeff);
        // The skip and first suffix coordinate were consumed in ring switching.
        let suffix: Vec<_> = claim.point.x_outer.iter().copied().map(f).collect();
        assert_eq!(suffix.len(),15);
        rows.push(suffix[..7].to_vec());
        cols.push(tensor(&[1],&suffix[7..]));
    }
    rows.push(wiring[80..87].to_vec());
    let mut group = vec![0;256];
    for i in 0..19 {
        let addr = circuit.cells().gate_word_addr(i,0);
        assert_eq!(addr & 127,0);
        group[addr>>7] ^= t[156+i];
    }
    cols.push(group);

    // Second oracle: explicitly rank every occupied cell, bypassing the
    // column-boundary polynomial and native blocked descent altogether.
    let banks: Vec<Vec<u128>> = rows.iter().zip(&cols).map(|(row,col)| {
        let r = tensor(&[1],row);
        let mut bank = Vec::with_capacity(dense);
        for (&h,&w) in heights.iter().zip(col) {
            bank.extend(r[..h].iter().map(|&x| mul(w,x)));
        }
        bank
    }).collect();
    let rho = &t[175..190];
    let twists = orbit(rho);
    for (j,r) in twists.iter().enumerate() {
        let w = prefix(r,dense);
        for i in 0..2 {
            assert!(dot(&banks[i],&w)==f(mp.values[i][j]),"dual claim {i}/{j}");
        }
        if j==0 { assert!(dot(&banks[2],&w)==f(mp.group_values[0]),"direct group"); }
    }

    let gamma = t[192];
    let mut powers = vec![1];
    for i in 0..256 { powers.push(mul(powers[i],gamma)); }
    let values: Vec<_> = mp.values.iter().flatten().chain(&mp.group_values).copied().map(f).collect();
    let target = dot(&powers,&values);
    observed.push(target);
    let point = &t[193..208];
    let rounds = folds(target,&mp.rounds,point);
    assert!(rounds[14]==f(mp.anchor.v),"anchor input");
    observed.extend(rounds);
    let g = twists.iter().zip(&powers).fold(0,|s,(r,&w)| s^mul(w,eq(r,point)));
    let e = eq(rho,point);
    observed.extend([g,e]);

    let sigma = &t[208..240];
    let anchor = folds(f(mp.anchor.v),&mp.anchor.rounds,sigma);
    let claim = anchor[31];
    observed.extend(anchor);
    let weights = columns(&heights,sigma);
    let scales = [g,mul(g,powers[128]),mul(e,powers[256])];
    let mut expect = 0;
    for i in 0..3 {
        let w = mul(scales[i],dot(&weights,&cols[i]));
        let part = mul(w,boundary(&rows[i],point,sigma));
        expect ^= part;
        observed.extend([part,w]);
    }
    assert_eq!(observed.len(),native.len());
    for (i,(&x,&y)) in observed.iter().zip(native).enumerate() {
        assert!(x==f(y),"assist checkpoint {i}");
    }
    assert!(claim==expect,"boundary");

    // Fixed-challenge arithmetic controls. No new transcript is claimed.
    let mut changed = values.clone();
    changed[0] ^= 1;
    assert!(dot(&powers,&changed)!=target);
    let mut changed = mp.rounds.clone();
    changed[14].0.lo ^= 1;
    assert!(folds(target,&changed,point)[14]!=f(mp.anchor.v));
    let mut changed = mp.anchor.rounds.clone();
    changed[31].0.lo ^= 1;
    assert!(folds(f(mp.anchor.v),&changed,sigma)[31]!=expect);
    let mut changed = heights.clone();
    changed[0] -= 1;
    let bad = columns(&changed,sigma);
    let endpoint = (0..3).fold(0,|s,i|s^mul(mul(scales[i],dot(&bad,&cols[i])),
                                             boundary(&rows[i],point,sigma)));
    assert!(endpoint!=claim);
    eprintln!("twisted occupied={dense} dual=256 groups=1 rounds=15 anchor=32 endpoints=3 mutations=4");
    total
}
