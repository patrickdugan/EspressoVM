//! Staging-only native Flock verifier. The verifier's only external input
//! besides commitment/proof is a trusted application record from vectors.py.
mod relation;
use flock_core::{
    circuit::{Cell, Circuit},
    field::F128,
    pcs::{
        PcsParams,
        ligerito::{LigeritoProfile, embedded_initial_k_or_default},
    },
    proof::R1csProofCircuitMerged,
    r1cs::BlockR1cs,
};
use flock_prover::{
    challenger::FsChallenger,
    pcs::Commitment,
    prover::{UnionSlotProverInput, prove_fast_ligerito_union_circuit},
    r1cs_hashes::sha2::{SHA256_IV, sha256_compress},
    schedule::{Registry, TableType},
    union::UnionInstance,
    verifier::{FlockVerifyError, verify_ligerito_union_circuit},
};
use relation::{Compression, NU, REQUIRED, TAG};
use sha2::{Digest, Sha256};
use std::{array::from_fn, env, fs, path::Path, time::Instant};

const DOMAIN: &[u8] = b"espressovm/pqgc05/sha256-release/v1";
fn hex(d: &[u8]) -> String {
    d.iter().map(|x| format!("{x:02x}")).collect()
}
fn word(b: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
    )
}
fn pack(x: &[u32]) -> F128 {
    F128::new(
        x[0] as u64 | (x[1] as u64) << 32,
        x[2] as u64 | (x[3] as u64) << 32,
    )
}
fn pubcell(i: usize) -> Cell {
    Cell::new(19 + (i >> NU), i % 128)
}
fn pad(data: &[u8]) -> Vec<u8> {
    let mut padded = data.to_vec();
    padded.push(128);
    padded.resize((data.len() + 9).next_multiple_of(64) - 8, 0);
    padded.extend(((data.len() * 8) as u64).to_be_bytes());
    padded
}

struct Instance {
    public: Vec<F128>,
    fixed: Vec<Option<F128>>,
    wires: Vec<Vec<Cell>>,
    rows: Vec<Compression>,
    relay: Vec<F128>,
}
impl Instance {
    fn add(&mut self, w: F128, fixed: bool) -> Cell {
        let c = pubcell(self.public.len());
        self.public.push(w);
        self.fixed.push(fixed.then_some(w));
        c
    }
    fn parse(data: &[u8]) -> Option<Self> {
        const HEADER: usize = 36 * 16;
        if data.len() > 8192 || data.get(..16)? != TAG {
            return None;
        }
        let public: Vec<_> = data.get(..HEADER)?.chunks_exact(16).map(word).collect();
        for &i in &[11, 16, 17, 18, 19, 20, 21, 22] {
            let max = if i >= 21 {
                65535
            } else {
                2_100_000_000_000_000
            };
            if public[i].hi != 0 || public[i].lo > max {
                return None;
            }
        }
        let mut s = Self {
            public,
            fixed: vec![None; HEADER / 16],
            wires: vec![],
            rows: vec![],
            relay: vec![],
        };
        s.fixed[0] = Some(word(TAG));
        s.wires.push(vec![pubcell(0), Cell::new(17, 0)]);
        let ok = s.add(F128::new(REQUIRED, 0), true);
        s.wires.push(vec![ok, Cell::new(18, 0)]);
        s.wires
            .push(vec![pubcell(11), pubcell(16), pubcell(17), Cell::new(6, 0)]);
        for i in 0..5 {
            s.wires.push(vec![pubcell(18 + i), Cell::new(7 + i, 0)]);
            s.relay.push(s.public[23 + i]);
            s.wires
                .push(vec![pubcell(23 + i), pubcell(28 + i), Cell::new(12, i)]);
        }
        for (i, name) in ["terminal", "terminal", "release"].iter().enumerate() {
            let mut buf = [0u8; 16];
            buf[..name.len()].copy_from_slice(name.as_bytes());
            let expected = s.add(word(&buf), true);
            s.relay.push(s.public[33 + i]);
            s.wires
                .push(vec![pubcell(33 + i), expected, Cell::new(12, 5 + i)]);
        }
        let mut iv = [
            vec![s.add(pack(&SHA256_IV), true)],
            vec![s.add(pack(&SHA256_IV[4..]), true)],
        ];
        let mut rest = &data[HEADER..];
        for output in [1, 3, 5, 7] {
            let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
            if len == 0 || len > 8192 {
                return None;
            }
            let padded = pad(rest.get(4..4 + len)?);
            rest = &rest[4 + len..];
            let mut h = SHA256_IV;
            for (i, bytes) in padded.chunks_exact(64).enumerate() {
                let r = s.rows.len();
                if r >= 128 {
                    return None;
                }
                for j in 0..2 {
                    let cell = Cell::new(j, r);
                    if i == 0 {
                        iv[j].push(cell);
                    } else {
                        s.wires.push(vec![Cell::new(13 + j, r - 1), cell]);
                    }
                }
                let m: [u32; 16] =
                    from_fn(|k| u32::from_be_bytes(bytes[4 * k..4 * k + 4].try_into().unwrap()));
                for j in 0..4 {
                    let p = s.add(pack(&m[4 * j..]), false);
                    s.wires.push(vec![p, Cell::new(2 + j, r)]);
                }
                s.rows.push((h, m));
                h = sha256_compress(&h, &m);
            }
            for j in 0..2 {
                let mut wire = vec![Cell::new(15 + j, s.rows.len() - 1), pubcell(output + j)];
                if output == 5 {
                    wire.push(pubcell(14 + j));
                }
                if output == 7 {
                    wire.extend([pubcell(9 + j), pubcell(12 + j)]);
                }
                s.wires.push(wire);
            }
        }
        s.wires.extend(iv);
        (rest.is_empty() && s.rows.len() >= 8).then_some(s)
    }
    fn circuit(&self, registry: &Registry) -> Circuit {
        Circuit::new_with_fixed_public(
            registry,
            vec![self.rows.len()],
            self.fixed.clone(),
            self.wires.clone(),
        )
        .unwrap()
    }
}

fn params(u: &UnionInstance) -> PcsParams {
    let profile = LigeritoProfile::Fast;
    let m = u.dense_m();
    let k = embedded_initial_k_or_default(m, profile);
    PcsParams {
        m,
        log_inv_rate: 1,
        log_batch_size: k,
        profile,
        num_lanes: u.commit_lanes(k),
        merkle_hash: Default::default(),
    }
}
type Proof = (R1csProofCircuitMerged, Commitment);
struct Engine {
    block: BlockR1cs,
    registry: Registry,
}
impl Engine {
    fn new() -> Self {
        let block = relation::matrices();
        let registry = Registry::new(
            vec![TableType::from_block_r1cs(&block).with_io_schema(relation::schema())],
            NU,
        );
        Self { block, registry }
    }
    fn prove(&self, s: &Instance) -> Proof {
        let u = UnionInstance::new(&self.registry, vec![s.rows.len()]);
        let nums = [16, 18, 19, 20, 21, 22].map(|i| s.public[i]);
        let witness = relation::witness(&self.block, &s.rows, nums, &s.relay);
        let input = UnionSlotProverInput::new(witness, self.block.csc_lincheck_circuit());
        // The pinned entry points call UnionInstance::bind_statement_circuit
        // internally, after commitment and before any PIOP challenges.
        let (proof, cm, _) = prove_fast_ligerito_union_circuit(
            &u,
            &s.circuit(&self.registry),
            &s.public,
            &params(&u),
            vec![input],
            vec![],
            &mut FsChallenger::new(DOMAIN),
        );
        (proof, cm)
    }
    fn verify(&self, s: &Instance, p: &Proof, domain: &[u8]) -> Result<(), FlockVerifyError> {
        let u = UnionInstance::new(&self.registry, vec![s.rows.len()]);
        verify_ligerito_union_circuit(
            &u,
            &s.circuit(&self.registry),
            &s.public,
            &[self.block.csc_lincheck_circuit()],
            &p.1,
            &p.0,
            &params(&u),
            &mut FsChallenger::new(domain),
        )
        .map(|_| ())
    }
}
fn size<T: serde::Serialize>(x: &T) -> u64 {
    bincode::serialized_size(x).unwrap()
}
fn main() {
    let dir = env::args().nth(1).unwrap();
    let start = Instant::now();
    let engine = Engine::new();
    // Local harness only. Both records come from the application, never a
    // peer. Keep the prover and verifier calls independent for substitution.
    if dir == "--pair" {
        let read = |i| {
            let path = env::args().nth(i).unwrap();
            assert!(fs::metadata(&path).unwrap().len() <= 8192);
            Instance::parse(&fs::read(path).unwrap()).unwrap()
        };
        let proof = engine.prove(&read(2));
        match engine.verify(&read(3), &proof, DOMAIN) {
            Ok(()) => println!("accepted"),
            Err(_) => println!("rejected"),
        }
        return;
    }
    println!(
        "setup_us {} useful_bits {}",
        start.elapsed().as_micros(),
        engine.block.useful_bits
    );
    let get = |name: &str| fs::read(Path::new(&dir).join(format!("{name}.bin"))).unwrap();
    let raw = get("valid0");
    let s = Instance::parse(&raw).unwrap();
    let circuit = s.circuit(&engine.registry);
    println!(
        "profile {} {} {} {} {:?}",
        hex(&circuit.digest()),
        s.rows.len(),
        s.public.len(),
        circuit.wires().len(),
        params(&UnionInstance::new(&engine.registry, vec![s.rows.len()]))
    );
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.retain(|p| p.extension().is_some_and(|s| s == "bin"));
    paths.sort_by_key(|p| {
        (
            !p.file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("valid"),
            p.clone(),
        )
    });
    let mut valid = Vec::new();
    for path in paths {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let data = fs::read(&path).unwrap();
        let prover = Instance::parse(&data).unwrap();
        let start = Instant::now();
        let p = engine.prove(&prover);
        let proving = start.elapsed().as_micros();
        let verifier = Instance::parse(&data).unwrap();
        let start = Instant::now();
        let result = engine.verify(&verifier, &p, DOMAIN);
        let verifying = start.elapsed().as_micros();
        println!(
            "case {name} {proving} {verifying} {} {} {} {:?}",
            size(&p.0),
            size(&p.1),
            hex(&Sha256::digest(bincode::serialize(&p).unwrap())),
            result
        );
        if name.starts_with("valid") {
            result.unwrap();
            assert_eq!(
                circuit.digest(),
                verifier.circuit(&engine.registry).digest()
            );
            valid.push((verifier, p));
        } else {
            assert!(matches!(result, Err(FlockVerifyError::Wiring(_))));
        }
    }
    assert_eq!(valid.len(), 4);
    for (i, (_, proof)) in valid.iter().enumerate() {
        for (j, (statement, _)) in valid.iter().enumerate() {
            if i != j {
                engine.verify(statement, proof, DOMAIN).unwrap_err();
            }
        }
    }
    let p = &valid[0].1;
    let gkr = &p.0.wiring.gkr;
    println!(
        "wiring layers={} rounds={} nonces={} gather={} publics_digest={}",
        gkr.layers.len(),
        gkr.layers.iter().map(|l| l.rounds.len()).sum::<usize>(),
        gkr.grinding_nonces.len(),
        p.0.wiring.gather.len(),
        hex(&flock_core::union::publics_digest(&s.public))
    );
    #[cfg(all(feature = "mul-count", feature = "hash-count"))]
    {
        use flock_core::field::gf2_128::op_count;
        use flock_prover::{challenger::fs_count, merkle::hash_count};
        fs_count::reset();
        hash_count::reset();
        let (verdict, ops) = op_count::measure(|| engine.verify(&s, p, DOMAIN));
        verdict.unwrap();
        println!(
            "instrumented native_muls={} invs={} merkle={:?} transcript={:?}",
            ops.native_muls,
            ops.invs,
            hash_count::snapshot(),
            fs_count::snapshot()
        );
    }
    println!(
        "components boolean={} wiring={} pcs={}",
        size(&p.0.boolean),
        size(&p.0.wiring),
        size(&p.0.pcs_open)
    );
    for i in 0..12 {
        let mut changed = Instance::parse(&raw).unwrap();
        changed.public[i].lo ^= 1;
        engine.verify(&changed, p, DOMAIN).unwrap_err();
    }
    let mut wrong = Instance::parse(&raw).unwrap();
    wrong.fixed[1] = Some(wrong.public[1]);
    assert_ne!(wrong.circuit(&engine.registry).digest(), circuit.digest());
    engine.verify(&wrong, p, DOMAIN).unwrap_err();
    engine.verify(&s, p, b"wrong-domain").unwrap_err();
    let mut altered = p.clone();
    altered.1.cap[0][0] ^= 1;
    engine.verify(&s, &altered, DOMAIN).unwrap_err();
    let mut altered = p.clone();
    altered.0.wiring.gather[0].lo ^= 1;
    engine.verify(&s, &altered, DOMAIN).unwrap_err();
    let mut altered = p.clone();
    altered.0.pcs_open.q_eval.lo ^= 1;
    engine.verify(&s, &altered, DOMAIN).unwrap_err();
    for i in [0, 15, 184, 191] {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        assert!(Instance::parse(&bad).is_none());
    }
    assert!(Instance::parse(&raw[..raw.len() - 1]).is_none());
    assert!(Instance::parse(&[raw.as_slice(), &[0]].concat()).is_none());
    println!("controls substitution=12 public=12 proof_and_vk=5 parser=6");
}
