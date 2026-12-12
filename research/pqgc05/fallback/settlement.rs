// Included inside the pinned whir-bitvm integration test to reuse its
// VK-to-spec compiler, proof codec and gate accounting.
use spartan_whir::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, validate_satisfaction};
use std::io::{BufReader, BufWriter, Read, Write};

fn limbs(bytes: &[u8]) -> Vec<KB> {
    bytes
        .chunks(3)
        .map(|c| KB::from_u32(c.iter().rev().fold(0, |v, &b| (v << 8) + b as u32)))
        .collect()
}

// The verifier preprocesses public SHA-256 messages here. Unlike the Flock
// profile, DirectSparse does not prove the SHA-256 compression steps.
fn application(raw: &[u8]) -> (R1csShape<KB>, R1csWitness<KB>, Vec<KB>) {
    assert!((576..=8192).contains(&raw.len()));
    let mut rest = &raw[576..];
    let hashes: Vec<_> = (0..4)
        .map(|_| {
            let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            assert!(n > 0 && n <= rest.len() - 4);
            let h = Sha256::digest(&rest[4..4 + n]);
            rest = &rest[4 + n..];
            h
        })
        .collect();
    assert!(rest.is_empty());
    let mut actual = raw[..192].to_vec();
    let mut expected = b"ESPQGCSTMTv1\0\0\0\0".to_vec();
    for h in &hashes {
        expected.extend_from_slice(h);
    }
    expected.extend_from_slice(&raw[192..224]); // expected root from caller
    expected.extend_from_slice(&raw[256..272]); // funded payout
    actual.extend_from_slice(&raw[192..256]); // anchor and tx policy
    expected.extend_from_slice(&hashes[3]);
    expected.extend_from_slice(&hashes[2]);
    actual.extend_from_slice(&raw[272..288]); // tx output amount
    expected.extend_from_slice(&raw[256..272]);
    actual.extend_from_slice(&raw[448..528]); // tx input and beneficiary
    expected.extend_from_slice(&raw[368..448]);
    actual.extend_from_slice(&raw[528..576]);
    for name in ["terminal", "terminal", "release"] {
        expected.extend_from_slice(name.as_bytes());
        expected.resize(expected.len() + 16 - name.len(), 0);
    }
    assert_eq!(actual.len(), expected.len());
    let mut pi = limbs(&actual);
    let width = pi.len();
    pi.extend(limbs(&expected));
    let nums = [16, 18, 19, 20, 21, 22].map(|i| {
        let n = u128::from_le_bytes(raw[16 * i..16 * i + 16].try_into().unwrap());
        assert!(n < if i >= 21 { 65536 } else { 1 << 20 });
        KB::from_u32(n as u32)
    });
    pi.extend(nums);
    let mut w = Vec::new();
    let mut a = Vec::new();
    let mut b = Vec::new();
    let mut c = Vec::new();
    const V: usize = 512;
    let one = KB::ONE;
    let entry = |row, col, val| SparseMatEntry { row, col, val };
    // Constrain a witness copy to both the claimed and authoritative limbs.
    for j in 0..width {
        w.push(pi[j]);
        for i in [j, width + j] {
            let row = b.len();
            a.push(entry(row, j, one));
            b.push(entry(row, V, one));
            c.push(entry(row, V + 1 + i, one));
        }
    }
    let [pay, fund, recovery, fee, delay, window] = std::array::from_fn(|i| V + 1 + 2 * width + i);
    // Every linear slack must be nonnegative and fit 20 bits. The public
    // operands are bounded before conversion, so no field wrap can help.
    for terms in [
        vec![(pay, one), (V, -one)],
        vec![(recovery, one), (V, -one)],
        vec![(fund, one), (pay, -one), (V, -one)],
        vec![(fund, one), (recovery, -one), (V, -one)],
        vec![(fee, one), (fund, -one), (pay, one)],
        vec![(fee, one), (fund, -one), (recovery, one)],
        vec![(delay, one), (window, -one)],
        vec![(window, one), (V, -one)],
    ] {
        let value = terms.iter().fold(KB::ZERO, |sum, &(col, f)| {
            sum + f * if col == V { one } else { pi[col - V - 1] }
        });
        let start = w.len();
        for i in 0..20 {
            let row = b.len();
            let e = entry(row, w.len(), one);
            a.push(e.clone());
            b.push(e.clone());
            c.push(e);
            w.push(KB::from_u32((value.as_canonical_u32() >> i) & 1));
        }
        let row = b.len();
        a.extend(terms.iter().map(|&(col, v)| entry(row, col, v)));
        b.push(entry(row, V, one));
        c.extend((0..20).map(|i| entry(row, start + i, KB::from_u32(1 << i))));
    }
    assert!(w.len() <= V && pi.len() < V && b.len() <= V);
    w.resize(V, KB::ZERO);
    let matrix = |entries| SparseMatrix {
        num_rows: V,
        num_cols: V + 1 + pi.len(),
        entries,
    };
    (
        R1csShape {
            num_cons: V,
            num_vars: V,
            num_io: pi.len(),
            a: matrix(a),
            b: matrix(b),
            c: matrix(c),
        },
        R1csWitness { w },
        pi,
    )
}

#[test]
fn pqgc05_release() {
    let dir = PathBuf::from(std::env::var("CASES").unwrap());
    let action = std::env::var("ACTION").unwrap_or("profile".into());
    let start = Instant::now();
    let (shape, w, public) = application(&fs::read(dir.join("valid0.bin")).unwrap());
    let (_, _, other) = application(&fs::read(dir.join("valid1.bin")).unwrap());
    for path in fs::read_dir(&dir).unwrap() {
        let path = path.unwrap().path();
        if path.extension().is_some_and(|x| x == "bin") {
            let (_, wit, pi) = application(&fs::read(&path).unwrap());
            assert_eq!(
                validate_satisfaction(&shape, &wit, &pi).is_ok(),
                path.file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("valid")
            );
        }
    }
    let mut cfg = control_config();
    cfg.whir_params.folding_factor = 2;
    cfg.whir_params.rs_domain_initial_reduction_factor = 2;
    let (pk, vk) = PoseidonSpartanProtocol::<EF>::setup_with_config(&shape, &cfg).unwrap();
    let spec = spec_from_vk(&vk, LEANVM_CONTROL_PROFILE_NUMBER, true);
    let setup = start.elapsed().as_micros();
    let proof_path = std::env::var_os("SESSION").map(|d| PathBuf::from(d).join("proof"));
    let words = if action == "evaluate" {
        let path = proof_path.unwrap();
        assert!(fs::metadata(&path).unwrap().len() <= 65536);
        let raw = fs::read(path).unwrap();
        assert_eq!(raw.len() % 4, 0);
        raw.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect()
    } else {
        let proof = pk.prove(w, public.clone()).unwrap();
        vk.verify(&public, &proof).unwrap();
        vk.verify(&other, &proof).unwrap_err();
        let words = encode_control_guest_input(&proof).unwrap();
        if let Some(path) = proof_path {
            let bytes: Vec<_> = words.iter().flat_map(|v| v.to_le_bytes()).collect();
            fs::File::create_new(path).unwrap().write_all(&bytes).unwrap();
        }
        words
    };
    let framed = FramedProofWords::from_lvsw_words(&spec, &words);
    let want = std::env::var("CASE").unwrap_or("valid0".into()) == "valid0";
    let claim = if want { public } else { other };
    let pis: Vec<_> = claim.iter().map(|v| v.as_canonical_u32()).collect();
    let digest = control_statement_digest(&claim).map(|v| v.as_canonical_u32());
    let bits = framed.to_input_bits(Some(&pis), Some(&digest));
    assert_eq!(bits.len(), 112358);
    assert_eq!(format!("{:x}",Sha256::digest(serde_json::to_vec(&spec).unwrap())),
        "a7ded230f71d21671acd425da3018fd1f295950671cccbe11f30919a2332d181");
    println!(
        "profile setup_us={setup} native_total_us={} io={} proof_bytes={} input_bits={} spec_bytes={} spec_sha256={:x} input_sha256={:x}",
        start.elapsed().as_micros(),
        pis.len(),
        words.len() * 4,
        bits.len(),
        serde_json::to_vec(&spec).unwrap().len(),
        Sha256::digest(serde_json::to_vec(&spec).unwrap()),
        Sha256::digest(bits.iter().map(|&b| b as u8).collect::<Vec<_>>())
    );
    if action == "profile" {
        let (ok, nf, free, _) =
            exec_verifier_profiled(&spec, &StatementBinding::DynamicInput, &bits);
        println!(
            "execute ok={ok} nonfree={nf} free={free} logical_bytes={} elapsed_ms={}",
            nf * 16,
            start.elapsed().as_millis()
        );
        assert_eq!(ok, want);
    } else {
        session(&spec, bits, &action, want);
    }
}
