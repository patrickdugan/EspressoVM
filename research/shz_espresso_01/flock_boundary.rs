//! Separate-process authoritative Native Flock (`flock@d5050a6b`) verifier boundary (`PQGC-06` Milestone B).
//!
//! Enforces strict bounded `FM06` wire framing (reusing `research/pqgc06/math/decode.rs`
//! with zero wire size hints, max 336 KiB, max 16,384 elements, canonical roundtrip)
//! and cleanly separates `parser_rejected` (exit 2), `crypto_rejected` (exit 3), and
//! `record_rejected` (exit 4) from `accepted` (exit 0).
//!
//! Subcommands:
//!   prove           <record.bin> <out.fm06>
//!   verify          <authoritative_record.bin> <in.fm06>
//!   parser-controls <valid.fm06>

mod decode;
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
use std::{array::from_fn, env, fs, process, time::Instant};

const DOMAIN: &[u8] = b"espressovm/pqgc05/sha256-release/v1";
const FM06_LIMIT: usize = 336 * 1024;
type Proof = (R1csProofCircuitMerged, Commitment);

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

fn encode_fm06(p: &Proof) -> Option<Vec<u8>> {
    let pair = (&p.1, &p.0);
    let len = bincode::serialized_size(&pair).ok()?;
    if len > FM06_LIMIT as u64 {
        return None;
    }
    let mut frame = b"FM06".to_vec();
    frame.extend((len as u32).to_le_bytes());
    bincode::serialize_into(&mut frame, &pair).ok()?;
    Some(frame)
}

fn parse_fm06(e: &[u8]) -> Option<Proof> {
    if !e.starts_with(b"FM06")
        || e.len() > FM06_LIMIT + 8
        || u32::from_le_bytes(e.get(4..8)?.try_into().ok()?) as usize != e.len() - 8
        || u64::from_le_bytes(e.get(8..16)?.try_into().ok()?) != 128
    {
        return None;
    }
    let (cm, p): (Commitment, R1csProofCircuitMerged) = decode::decode(&e[8..])?;
    let b = p.boolean.as_ref()?;
    if p.element.is_some()
        || p.wiring.bus.is_some()
        || p.wiring.gather.len() != 19
        || b.zerocheck.round1_ab.len() != 64
        || b.zerocheck.round1_c.len() != 64
        || b.lincheck.z_partial.len() != 64
        || b.lincheck.matrix_evals.len() != 1
    {
        return None;
    }
    let g = &p.wiring.gkr;
    let open = &p.pcs_open;
    if g.layers.is_empty()
        || g.layers.len() > 16
        || g.layers.iter().enumerate().any(|(i, l)| l.rounds.len() != i)
        || open.ring_switches.is_empty()
        || open.ring_switches.iter().any(|r| r.s_hat_v.len() != 128)
        || !matches!(&open.inner, flock_core::pcs::MergedInnerOpen::Split(_))
    {
        return None;
    }
    let mp = &open.frobenius;
    if mp.values.is_empty()
        || mp.values.iter().any(|v| v.len() != 128)
        || mp.group_values.len() != 1
        || mp.anchor.rounds.len() != 32
    {
        return None;
    }
    Some((p, cm))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: flock_boundary <prove|verify|parser-controls> ...");
        process::exit(1);
    }
    match args[1].as_str() {
        "prove" => {
            assert_eq!(args.len(), 4);
            let raw = fs::read(&args[2]).unwrap();
            let inst = Instance::parse(&raw).unwrap_or_else(|| {
                println!(r#"{{"status":"record_rejected"}}"#);
                process::exit(4);
            });
            let engine = Engine::new();
            let t0 = Instant::now();
            let proof = engine.prove(&inst);
            let prove_ms = t0.elapsed().as_millis();
            let frame = encode_fm06(&proof).expect("FM06 frame exceeded 336 KiB limit");
            fs::write(&args[3], &frame).unwrap();
            let c_dig = hex(&inst.circuit(&engine.registry).digest());
            let f_sha = hex(&Sha256::digest(&frame));
            println!(
                r#"{{"action":"prove","status":"proved","rows":{},"frame_bytes":{},"frame_sha256":"{}","circuit_digest":"{}","prove_ms":{}}}"#,
                inst.rows.len(),
                frame.len(),
                f_sha,
                c_dig,
                prove_ms
            );
        }
        "verify" => {
            assert_eq!(args.len(), 4);
            let rec_meta = fs::metadata(&args[2]).unwrap();
            if rec_meta.len() > 8192 {
                println!(r#"{{"action":"verify","status":"record_rejected"}}"#);
                process::exit(4);
            }
            let raw_rec = fs::read(&args[2]).unwrap();
            let Some(inst) = Instance::parse(&raw_rec) else {
                println!(r#"{{"action":"verify","status":"record_rejected"}}"#);
                process::exit(4);
            };
            let frame_meta = fs::metadata(&args[3]).unwrap();
            if frame_meta.len() > (FM06_LIMIT + 8) as u64 {
                println!(r#"{{"action":"verify","status":"parser_rejected","reason":"exceeds_336kib_limit"}}"#);
                process::exit(2);
            }
            let raw_frame = fs::read(&args[3]).unwrap();
            let Some(proof) = parse_fm06(&raw_frame) else {
                println!(r#"{{"action":"verify","status":"parser_rejected","reason":"invalid_fm06_frame"}}"#);
                process::exit(2);
            };
            let engine = Engine::new();
            let t0 = Instant::now();
            let res = engine.verify(&inst, &proof, DOMAIN);
            let verify_ms = t0.elapsed().as_millis();
            let c_dig = hex(&inst.circuit(&engine.registry).digest());
            let f_sha = hex(&Sha256::digest(&raw_frame));
            match res {
                Ok(()) => {
                    println!(
                        r#"{{"action":"verify","status":"accepted","rows":{},"frame_bytes":{},"frame_sha256":"{}","circuit_digest":"{}","verify_ms":{}}}"#,
                        inst.rows.len(),
                        raw_frame.len(),
                        f_sha,
                        c_dig,
                        verify_ms
                    );
                }
                Err(e) => {
                    let err_s = format!("{e:?}").replace('\\', "/").replace('"', "'");
                    println!(
                        r#"{{"action":"verify","status":"crypto_rejected","error":"{}","frame_bytes":{},"frame_sha256":"{}","verify_ms":{}}}"#,
                        err_s,
                        raw_frame.len(),
                        f_sha,
                        verify_ms
                    );
                    process::exit(3);
                }
            }
        }
        "parser-controls" => {
            assert_eq!(args.len(), 3);
            let frame = fs::read(&args[2]).unwrap();
            let p = parse_fm06(&frame).expect("baseline frame must parse");
            assert_eq!(encode_fm06(&p).unwrap(), frame);
            let cm_len = bincode::serialized_size(&p.1).unwrap() as usize;
            let flag = 8 + cm_len;
            let mut rejected = 0usize;

            // 1-3: truncated header, truncated tail, unannounced trailing byte
            for bad in [&frame[..7], &frame[..frame.len() - 1], &[&frame[..], &[0]].concat()] {
                assert!(parse_fm06(bad).is_none());
                rejected += 1;
            }
            // 4-9: header/magic/length/bool/seq-len corruptions
            for (i, n) in [(0, 4), (4, 4), (8, 8), (flag, 1), (flag + 1, 8), (flag + 9 + 64 * 16, 8)] {
                let mut bad = frame.clone();
                bad[i..i + n].fill(255);
                assert!(parse_fm06(&bad).is_none());
                rejected += 1;
            }
            // 10: length-announced trailing byte
            let mut extra = frame.clone();
            extra.push(0);
            let n = extra.len() - 8;
            extra[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            assert!(parse_fm06(&extra).is_none());
            rejected += 1;
            // 11: oversized frame (> 336 KiB)
            assert!(parse_fm06(&vec![0u8; FM06_LIMIT + 9]).is_none());
            rejected += 1;
            // 12-15: structural schema violations inside valid bincode
            let mut short = p.clone();
            short.0.wiring.gkr.layers[5].rounds.pop();
            assert!(parse_fm06(&encode_fm06(&short).unwrap()).is_none());
            rejected += 1;

            let mut short = p.clone();
            short.0.pcs_open.ring_switches[0].s_hat_v.pop();
            assert!(parse_fm06(&encode_fm06(&short).unwrap()).is_none());
            rejected += 1;

            let mut short = p.clone();
            short.0.pcs_open.frobenius.values[1].pop();
            assert!(parse_fm06(&encode_fm06(&short).unwrap()).is_none());
            rejected += 1;

            let mut short = p.clone();
            short.0.pcs_open.frobenius.anchor.rounds.pop();
            assert!(parse_fm06(&encode_fm06(&short).unwrap()).is_none());
            rejected += 1;

            println!(
                r#"{{"action":"parser-controls","status":"ok","frame_bytes":{},"parser_negatives_rejected":{}}}"#,
                frame.len(),
                rejected
            );
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(1);
        }
    }
}
