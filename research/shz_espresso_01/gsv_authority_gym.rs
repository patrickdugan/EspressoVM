//! Real-GSV (`garbled-snark-verifier@af374b4a`) Output Authority Gym (`PQGC-06` Milestone A).
//!
//! Executes genuine `GarbleMode<AesCcrGateHasher, Sink>` and separate-process
//! `EvaluateMode<AesCcrGateHasher, Source>` over:
//!   1. `and2`: 2-input AND truth-table circuit (1 non-free AND gate, 16-byte ciphertext).
//!   2. `or2_wrong_fn`: 2-input OR circuit via De Morgan (also 1 non-free AND gate, 16-byte
//!      ciphertext — demonstrates wrong-function substitution under an identical profile!).
//!   3. `shz_eq64`: 64-bit SHZ settlement payout equality circuit (`claimed == expected`,
//!      63 non-free AND gates, 1,008-byte ciphertext) emitting real 16-byte wire labels
//!      whose SHA-256 hashlock `H_reject = SHA256(label_reject)` feeds live BIP-325 Signet
//!      causal BitVM disprove enforcement!
//!
//! Subcommands (designed for strict producer/evaluator OS process separation):
//!   produce  <circuit> <bits_csv> <session_dir> [--swap-output] [--write-reject-hash <path>]
//!   evaluate <circuit> <bits_csv> <session_dir> [--write-active-label <path>]
//!
//! No raw keys or wire labels are printed to stdout; disposable files live only inside
//! `<session_dir>` and are never committed to Git.

#[allow(unused_imports)]
use garbled_snark_verifier::{
    AesCcrGateHasher, CircuitContext, EvaluatedWire, GarbleMode, GarbledWire, Gate, GateHasher, S,
    WireId,
    circuit::{
        CiphertextHandler, CiphertextSource, CircuitBuilder, CircuitInput, CircuitMode,
        EncodeInput, EvaluateMode, FALSE_WIRE, StreamingMode, StreamingResult, TRUE_WIRE,
    },
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const CAP: usize = 1024;
const LABEL_DOMAIN: &[u8] = b"pqgc05/whir/label/v1";

struct Sink(BufWriter<fs::File>);
impl CiphertextHandler for Sink {
    type Result = ();
    fn handle(&mut self, ct: S) {
        self.0.write_all(&ct.to_u128().to_le_bytes()).unwrap();
    }
    fn finalize(mut self) {
        self.0.flush().unwrap();
    }
}

struct Source(BufReader<fs::File>);
fn take<const N: usize>(input: &mut impl Read) -> [u8; N] {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).unwrap();
    bytes
}
impl CiphertextSource for Source {
    type Result = ();
    fn recv(&mut self) -> Option<S> {
        Some(S::from_u128(u128::from_le_bytes(take(&mut self.0))))
    }
    fn finalize(mut self) {
        assert_eq!(self.0.read(&mut [0]).unwrap(), 0);
    }
}

struct GIn(usize);
impl CircuitInput for GIn {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        (0..self.0).map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl<H: GateHasher, CTH: CiphertextHandler> EncodeInput<GarbleMode<H, CTH>> for GIn {
    fn encode(&self, w: &Vec<WireId>, mode: &mut GarbleMode<H, CTH>) {
        for id in w {
            let v = mode.issue_garbled_wire();
            mode.feed_wire(*id, v);
        }
    }
}

struct Selected(Vec<EvaluatedWire>);
impl CircuitInput for Selected {
    type WireRepr = Vec<WireId>;
    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Vec<WireId> {
        self.0.iter().map(|_| issue()).collect()
    }
    fn collect_wire_ids(w: &Vec<WireId>) -> Vec<WireId> {
        w.clone()
    }
}
impl EncodeInput<EvaluateMode<AesCcrGateHasher, Source>> for Selected {
    fn encode(&self, w: &Vec<WireId>, mode: &mut EvaluateMode<AesCcrGateHasher, Source>) {
        for (&id, label) in w.iter().zip(&self.0) {
            mode.feed_wire(id, label.clone());
        }
    }
}

fn xor_w<C: CircuitContext>(c: &mut C, a: WireId, b: WireId) -> WireId {
    if a == FALSE_WIRE {
        return b;
    }
    if b == FALSE_WIRE {
        return a;
    }
    if a == b {
        return FALSE_WIRE;
    }
    let o = c.issue_wire();
    c.add_gate(Gate::xor(a, b, o));
    o
}

fn not_w<C: CircuitContext>(c: &mut C, a: WireId) -> WireId {
    if a == FALSE_WIRE {
        return TRUE_WIRE;
    }
    if a == TRUE_WIRE {
        return FALSE_WIRE;
    }
    xor_w(c, a, TRUE_WIRE)
}

fn and_w<C: CircuitContext>(c: &mut C, a: WireId, b: WireId) -> WireId {
    if a == FALSE_WIRE || b == FALSE_WIRE {
        return FALSE_WIRE;
    }
    if a == TRUE_WIRE {
        return b;
    }
    if b == TRUE_WIRE {
        return a;
    }
    let o = c.issue_wire();
    c.add_gate(Gate::and(a, b, o));
    o
}

fn build_circuit<C: CircuitContext>(name: &str, c: &mut C, w: &[WireId]) -> WireId {
    match name {
        "and2" => {
            assert_eq!(w.len(), 2);
            and_w(c, w[0], w[1])
        }
        "or2_wrong_fn" => {
            // De Morgan OR: NOT(AND(NOT(a), NOT(b))) — identical 1 non-free AND gate & 16B ciphertext!
            assert_eq!(w.len(), 2);
            let na = not_w(c, w[0]);
            let nb = not_w(c, w[1]);
            let t = and_w(c, na, nb);
            not_w(c, t)
        }
        "shz_eq64" => {
            // 64-bit payout equality: claimed[0..64] == expected[64..128] (63 real non-free AND gates)
            assert_eq!(w.len(), 128);
            let mut eqs: Vec<WireId> = (0..64)
                .map(|i| {
                    let d = xor_w(c, w[i], w[64 + i]);
                    not_w(c, d)
                })
                .collect();
            while eqs.len() > 1 {
                let mut next = Vec::with_capacity((eqs.len() + 1) / 2);
                for pair in eqs.chunks(2) {
                    if pair.len() == 2 {
                        next.push(and_w(c, pair[0], pair[1]));
                    } else {
                        next.push(pair[0]);
                    }
                }
                eqs = next;
            }
            eqs[0]
        }
        other => panic!("unknown circuit: {other}"),
    }
}

fn label_hash(salt: u128, index: usize, choice: bool, label: S) -> [u8; 32] {
    Sha256::new()
        .chain_update(LABEL_DOMAIN)
        .chain_update(salt.to_le_bytes())
        .chain_update((index as u64).to_le_bytes())
        .chain_update([choice as u8])
        .chain_update(label.to_u128().to_le_bytes())
        .finalize()
        .into()
}

fn parse_bits(s: &str) -> Vec<bool> {
    if let Some(rest) = s.strip_prefix("u64pair:") {
        let parts: Vec<&str> = rest.split(',').collect();
        assert_eq!(parts.len(), 2);
        let a: u64 = parts[0].parse().unwrap();
        let b: u64 = parts[1].parse().unwrap();
        let mut bits = Vec::with_capacity(128);
        for i in 0..64 {
            bits.push(((a >> i) & 1) == 1);
        }
        for i in 0..64 {
            bits.push(((b >> i) & 1) == 1);
        }
        bits
    } else {
        s.split(',')
            .map(|p| match p.trim() {
                "0" => false,
                "1" => true,
                other => panic!("invalid bit: {other}"),
            })
            .collect()
    }
}

fn sha256_file(p: &Path) -> String {
    let data = fs::read(p).unwrap();
    hex::encode(Sha256::digest(&data))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: gsv_authority_gym <produce|evaluate> <circuit> <bits> <session_dir> [flags]");
        std::process::exit(2);
    }
    let action = args[1].as_str();
    let circuit = args[2].as_str();
    let bits = parse_bits(&args[3]);
    let dir = PathBuf::from(&args[4]);
    let swap_output = args.iter().any(|a| a == "--swap-output");
    let flag_val = |flag: &str| -> Option<PathBuf> {
        args.windows(2).find(|w| w[0] == flag).map(|w| PathBuf::from(&w[1]))
    };
    let reject_hash_out = flag_val("--write-reject-hash");
    let active_label_out = flag_val("--write-active-label");

    let n = bits.len();
    let ct_path = dir.join("ciphertext.bin");
    let setup_path = dir.join("setup.bin");
    let sel_path = dir.join("selected.bin");
    let start = Instant::now();

    match action {
        "produce" => {
            fs::create_dir_all(&dir).unwrap();
            let seed = rand::random::<[u8; 32]>();
            let sink = Sink(BufWriter::new(fs::File::create(&ct_path).unwrap()));
            let mode = GarbleMode::<AesCcrGateHasher, Sink>::new_with_seed(CAP, seed, sink);
            let salt = mode.gate_hasher_seed().to_u128();
            let circ_name = circuit.to_string();
            let g: StreamingResult<GarbleMode<AesCcrGateHasher, Sink>, _, Vec<GarbledWire>> =
                CircuitBuilder::run_streaming(GIn(n), mode, |ctx, w| {
                    vec![build_circuit(&circ_name, ctx, w.as_slice())]
                });
            let nonfree = g.gate_count.nonfree_gate_count();
            let ct_bytes = fs::metadata(&ct_path).unwrap().len();

            // Write W5-compatible setup commitment table (optional pre-HMAC output swap attack!)
            let mut pre = BufWriter::new(fs::File::create(&setup_path).unwrap());
            for v in [
                salt,
                g.true_wire_constant.select(true).to_u128(),
                g.false_wire_constant.select(false).to_u128(),
            ] {
                pre.write_all(&v.to_le_bytes()).unwrap();
            }
            for (i, wire) in g.input_wire_values.iter().enumerate() {
                for b in [false, true] {
                    pre.write_all(&label_hash(salt, i, b, wire.select(b))).unwrap();
                }
            }
            let out_wire = &g.output_value[0];
            for b in [false, true] {
                let effective = b ^ swap_output;
                pre.write_all(&label_hash(salt, n, b, out_wire.select(effective)))
                    .unwrap();
            }
            pre.flush().unwrap();

            // Commitment-before-selection: write selected input wire labels ONLY AFTER setup exists.
            let mut sel = BufWriter::new(fs::File::create(&sel_path).unwrap());
            for (wire, &b) in g.input_wire_values.iter().zip(&bits) {
                sel.write_all(&wire.select(b).to_u128().to_le_bytes()).unwrap();
            }
            sel.flush().unwrap();

            // Raw Bitcoin P2WSH hashlock H_reject = SHA256(label_reject_16B) (distinct from W5 salted commitment!)
            let raw_reject_label = out_wire.select(false).to_u128().to_le_bytes();
            let raw_h_reject = hex::encode(Sha256::digest(&raw_reject_label));
            if let Some(p) = reject_hash_out {
                fs::write(p, format!("{raw_h_reject}\n")).unwrap();
            }

            let out = serde_json::json!({
                "action": "produce",
                "circuit": circuit,
                "input_bits": n,
                "swap_output": swap_output,
                "nonfree_gates": nonfree,
                "ciphertext_bytes": ct_bytes,
                "setup_sha256": sha256_file(&setup_path),
                "ciphertext_sha256": sha256_file(&ct_path),
                "raw_bitcoin_h_reject_sha256": raw_h_reject,
                "elapsed_us": start.elapsed().as_micros(),
            });
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        "evaluate" => {
            let mut pre = BufReader::new(fs::File::open(&setup_path).unwrap());
            let [salt, t, f] = std::array::from_fn(|_| u128::from_le_bytes(take(&mut pre)));
            let mut sel = BufReader::new(fs::File::open(&sel_path).unwrap());
            let mut active = Vec::with_capacity(n);
            for (i, &b) in bits.iter().enumerate() {
                let label = S::from_u128(u128::from_le_bytes(take(&mut sel)));
                let pair = [take::<32>(&mut pre), take::<32>(&mut pre)];
                assert!(
                    pair[b as usize] == label_hash(salt, i, b, label),
                    "selected input label commitment mismatch at index {i}"
                );
                active.push(EvaluatedWire::new(label, b));
            }
            let outputs = [take::<32>(&mut pre), take::<32>(&mut pre)];
            assert_eq!(pre.read(&mut [0]).unwrap() + sel.read(&mut [0]).unwrap(), 0);

            let src = Source(BufReader::new(fs::File::open(&ct_path).unwrap()));
            let circ_name = circuit.to_string();
            let e: StreamingResult<EvaluateMode<AesCcrGateHasher, Source>, _, Vec<EvaluatedWire>> =
                CircuitBuilder::streaming_evaluation(
                    Selected(active),
                    CAP,
                    t,
                    f,
                    AesCcrGateHasher::new(S::from_u128(salt)),
                    src,
                    |ctx, w| vec![build_circuit(&circ_name, ctx, w.as_slice())],
                );
            let label = e.output_value[0].active_label;
            let [reject, accept] =
                [false, true].map(|b| outputs[b as usize] == label_hash(salt, n, b, label));
            assert!(accept ^ reject, "ambiguous output label decoding");
            let active_raw = label.to_u128().to_le_bytes();
            let active_raw_sha256 = hex::encode(Sha256::digest(&active_raw));
            if let Some(p) = active_label_out {
                // Disposable handover file ONLY (never exported or committed!)
                fs::write(p, format!("{}\n", hex::encode(active_raw))).unwrap();
            }

            let out = serde_json::json!({
                "action": "evaluate",
                "circuit": circuit,
                "decoded_accept": accept,
                "decoded_reject": reject,
                "nonfree_gates": e.gate_count.nonfree_gate_count(),
                "active_label_raw_sha256": active_raw_sha256,
                "elapsed_us": start.elapsed().as_micros(),
            });
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        other => panic!("expected produce or evaluate, got {other}"),
    }
}
