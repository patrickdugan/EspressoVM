//! Split Ligerito verifier arithmetic for the pinned 13-lane Fast profile.
//! The replayed tape is flattened in fork order. Words 240,241 close the
//! assist child. Word 242 starts the inner PCS (one batching coefficient).
use super::{Proof, F128, PcsParams};
use crate::boolean::{mul, tensor, split::{E, ONE, ZERO, U, equality, novel, residual, path}};
use flock_core::pcs::ligerito::SumcheckMessage256;

fn f(x: F128) -> u128 { x.lo as u128 | ((x.hi as u128)<<64) }

struct Reader<'a>(&'a [F128]);
impl Reader<'_> {
    fn take(&mut self, n: usize) -> Vec<u128> {
        let (a,b) = self.0.split_at(n);
        self.0 = b;
        a.iter().copied().map(f).collect()
    }
    fn word(&mut self) -> u128 { self.take(1)[0] }
}

// For q(X) = c + b X + a X^2, b = claim + a. Carry only (c,a).
fn message(m: &SumcheckMessage256) -> (E,E) {
    (E(f(m.u_0.c0),f(m.u_0.c1)), E(f(m.u_2.c0),f(m.u_2.c1)))
}
fn glue(q: &mut (E,E), m: &SumcheckMessage256, beta: u128) {
    let (c,a) = message(m);
    q.0 = q.0 ^ c*beta;
    q.1 = q.1 ^ a*beta;
}

// Bit order is little-endian within each stratum. No deduplication.
fn positions(words: &[u128], d: usize, depths: &[usize]) -> Vec<usize> {
    let mut result = Vec::new();
    for &k in depths {
        let shift = d-k;
        for j in 0..1usize<<k {
            let low = words[result.len()] as usize & ((1<<shift)-1);
            result.push((j<<shift) | low);
        }
    }
    assert_eq!(result.len(),words.len());
    result
}

// The first challenge after each code switch selects the F128 coordinate.
// Strip it from the point and multiply the basis by its interpolation factor.
fn project(levels: &[Vec<E>], start: usize) -> (Vec<E>, E) {
    let mut fixed = Vec::new();
    let mut scale = ONE;
    for r in &levels[start..] {
        fixed.extend_from_slice(&r[1..]);
        scale = scale * (ONE ^ r[0]*(ONE ^ U));
    }
    (fixed,scale)
}

pub(super) fn check(p: &Proof, params: &PcsParams, tape: &[F128], native: &[F128], export: bool) {
    let mut packets = Vec::new();
    let cfg = params.ligerito_verifier_config().unwrap();
    let open = &p.0.pcs_open;
    let split = open.inner.split();
    let proof = &split.ligerito;
    let last = cfg.recursive_steps;
    assert_eq!(params.num_lanes,Some(13));
    assert_eq!(cfg.initial_k,6);
    assert!(proof.initial_cap==p.1.cap && proof.recursive_caps.len()==last);
    assert!(proof.recursive_proofs.len()+1==last && split.ring_switches.is_empty());
    assert!(proof.sumcheck_transcript.is_empty() && proof.fold_grinding_nonces.is_empty());
    assert!(cfg.fold_grinding_bits.iter().all(|&b| b==0));
    let mut cursor = Reader(&tape[242..]);
    let gamma = cursor.word();
    let mut claim = E(mul(gamma,f(open.q_eval)),0);
    let mut checks = vec![claim];
    let mut messages = proof.sumcheck_transcript_f256.iter();
    let mut ood = proof.ood_values.iter();
    let mut extras = Vec::new();
    let mut consistency = Vec::new();
    let mut levels = Vec::new();
    let mut first = Vec::new();
    let mut dim = 15usize;
    let mut paths = 0;
    let mut siblings = 0;
    let mut leaf_bytes = 0;

    for _ in 0..cfg.ood_samples[0] {
        let mut z = cursor.take(dim);
        z.rotate_left(9);
        let beta = cursor.word();
        claim = claim ^ E(mul(beta,f(*ood.next().unwrap())),0);
        checks.push(claim);
        extras.push((0,z,beta));
    }
    let mut quad = message(messages.next().unwrap());
    for level in 0..=last {
        let k = if level==0 { cfg.initial_k } else { cfg.recursive_ks[level-1] };
        let mut lane = Vec::new();
        for _ in 0..k {
            let x = E(cursor.word(),cursor.word());
            lane.push(x);
            claim = quad.0 ^ x*(claim ^ quad.1 ^ x*quad.1);
            checks.push(claim);
            quad = message(messages.next().unwrap());
        }
        dim -= k;
        if level<last {
            for _ in 0..cfg.ood_samples[level+1] {
                let z = cursor.take(dim+1);
                let beta = cursor.word();
                glue(&mut quad,messages.next().unwrap(),beta);
                claim = claim ^ E(mul(beta,f(*ood.next().unwrap())),0);
                checks.push(claim);
                extras.push((level+1,z,beta));
            }
        }

        let cap = if level==0 { &proof.initial_cap } else { &proof.recursive_caps[level-1] };
        let (rows,flat) = if level==last {
            (&proof.final_proof.opened_rows,&proof.final_proof.merkle_proof)
        } else {
            let rp = if level==0 { &proof.initial_proof } else { &proof.recursive_proofs[level-1] };
            (&rp.opened_rows,&rp.merkle_proof)
        };
        let n = cfg.queries[level];
        let d = dim + cfg.log_inv_rates[level];
        let sched = &cfg.stratified[level];
        assert_eq!(d,sched.log_block_len);
        let queries = positions(&cursor.take(n),d,&sched.summand_depths);
        let depth = d-sched.summand_depths[0];
        let alpha = cursor.take(n.next_power_of_two().ilog2() as usize);
        let weights = tensor(&[1],&alpha);
        let lanes = if level==0 {13} else {1<<k};
        assert_eq!(cap.len(),1<<(d-depth));
        assert_eq!((rows.len(),flat.len()),(n,n*depth));
        let mut enforced = ZERO;
        let strata: Vec<_> = sched.summand_depths.iter().flat_map(|&k|
            (0..1usize<<k).map(move |j|(k,j))).collect();
        let mut lane_weights = vec![ONE];
        for &x in &lane {
            for j in 0..lane_weights.len() {
                let hi = lane_weights[j]*x;
                lane_weights[j] = lane_weights[j]^hi;
                lane_weights.push(hi);
            }
        }
        for (i,row) in rows.iter().enumerate() {
            assert_eq!(row.len(),lanes);
            let mut bytes: Vec<_> = row.iter().flat_map(|&x| f(x).to_le_bytes()).collect();
            let branch = &flat[i*depth..(i+1)*depth];
            assert!(path(&bytes,queries[i],branch,cap),"Merkle level {level} slot {i}");
            if export {
                // Only the fixed stratum bits select a cap slice outside GSV.
                // The full remaining address is supplied as input wires.
                let (k,j) = strata[i];
                let selectors = d-depth-k;
                let width = 1usize << selectors;
                let start = j*width;
                let low = queries[i] & ((1usize<<(d-k))-1);
                assert_eq!(queries[i]>>depth,start+(low>>depth));
                assert!(lanes<=64 && depth<=15 && selectors<=7);
                packets.extend([lanes as u8, depth as u8, selectors as u8]);
                packets.extend(u16::try_from(low).unwrap().to_le_bytes());
                packets.extend(&bytes);
                packets.extend_from_slice(branch.as_flattened());
                packets.extend_from_slice(cap[start..start+width].as_flattened());
            }
            if i==0 {
                bytes[0] ^= 1;
                assert!(!path(&bytes,queries[i],branch,cap));
                bytes[0] ^= 1;
                let mut bad = cap.clone();
                bad[queries[i]>>depth][0] ^= 1;
                assert!(!path(&bytes,queries[i],branch,&bad));
                if depth!=0 {
                    let mut bad = branch.to_vec();
                    bad[0][0] ^= 1;
                    assert!(!path(&bytes,queries[i],&bad,cap));
                }
            }
            let r = row.iter().zip(&lane_weights).fold(ZERO,|s,(&v,&w)|s ^ w*f(v));
            enforced = enforced ^ r*weights[i];
        }
        checks.push(enforced);
        let beta = cursor.word();
        if level<last { glue(&mut quad,messages.next().unwrap(),beta); }
        claim = claim ^ enforced*beta;
        checks.push(claim);
        consistency.push((dim,queries,weights,beta));
        if level==0 { first=lane; } else { levels.push(lane); }
        paths += n;
        siblings += flat.len();
        leaf_bytes += n*lanes*16;
        eprintln!("Fast level={level} k={k} dim={dim} lanes={lanes} queries={n} depth={depth} cap={} ood={}",
            cap.len(),cfg.ood_samples[level]);
        if level<last { dim += 1; }
    }
    assert!(cursor.0.is_empty() && messages.next().is_none() && ood.next().is_none());
    let (rest,scale) = project(&levels,0);
    first.extend(rest);
    let mut rho: Vec<_> = tape[175..190].iter().copied().map(f).collect();
    rho.rotate_left(9);
    let mut basis: Vec<_> = (0..1<<dim).map(|y| equality(&rho,&first,y,dim)*gamma*scale).collect();
    for (level,z,beta) in extras {
        let (mut fixed,factor) = if level==0 { (first.clone(),scale) } else { project(&levels,level) };
        if level>0 {
            let mut r = levels[level-1].clone();
            r.append(&mut fixed);
            fixed=r;
        }
        for (y,b) in basis.iter_mut().enumerate() {
            *b = *b ^ equality(&z,&fixed,y,dim)*factor*beta;
        }
    }
    for (level,(cols,indices,weights,beta)) in consistency.into_iter().enumerate() {
        let (fixed,factor) = project(&levels,level);
        assert_eq!(fixed.len()+dim,cols);
        for (index,w) in indices.into_iter().zip(weights) {
            let coeff = novel(index,cols);
            for (y,b) in basis.iter_mut().enumerate() {
                *b = *b ^ residual(&coeff,&fixed,y)*factor*mul(w,beta);
            }
        }
    }
    checks.extend_from_slice(&basis);
    let yr = &proof.final_proof.yr;
    assert_eq!(yr.len(),2*basis.len());
    let result = yr.chunks_exact(2).zip(basis).fold(ZERO,|s,(pair,b)|
        s ^ b*E(f(pair[0]),f(pair[1])));
    checks.push(result);
    assert_eq!(native.len(),2*checks.len());
    for (i,(&x,y)) in checks.iter().zip(native.chunks_exact(2)).enumerate() {
        assert!(x==E(f(y[0]),f(y[1])),"Fast checkpoint {i}");
    }
    assert!(result==claim,"final residual");
    // Perturb the final clear polynomial and recompute the inner product.
    let mut altered = yr.clone();
    altered[0].lo ^= 1;
    let changed = altered.chunks_exact(2).zip(&checks[checks.len()-1-yr.len()/2..checks.len()-1])
        .fold(ZERO,|s,(pair,&b)|s ^ b*E(f(pair[0]),f(pair[1])));
    assert!(changed!=claim);
    if export {
        let folder=std::path::PathBuf::from(std::env::var_os("MATH_INPUTS").unwrap());
        assert_eq!(paths,244+119+60);
        assert_eq!(siblings,1090);
        eprintln!("Fast ephemeral_path_bytes={}",packets.len());
        std::fs::write(folder.join("valid0.paths"),packets).unwrap();
    }
    eprintln!("Fast paths={paths} siblings={siblings} leaf_bytes={leaf_bytes} final_words={} extension_checks={}",
        yr.len(),checks.len());
}
