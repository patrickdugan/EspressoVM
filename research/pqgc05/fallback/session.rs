// Private temporary session files. No seed, delta, second label or raw
// output label crosses the producer/evaluator boundary.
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
fn label_hash(salt: u128, index: usize, choice: bool, label: S) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"pqgc05/whir/label/v1")
        .chain_update(salt.to_le_bytes())
        .chain_update((index as u64).to_le_bytes())
        .chain_update([choice as u8])
        .chain_update(label.to_u128().to_le_bytes())
        .finalize()
        .into()
}
fn session(spec: &SpartanWhirVerifierSpec, bits: Vec<bool>, action: &str, want: bool) {
    let dir = PathBuf::from(std::env::var("SESSION").unwrap());
    let start = Instant::now();
    let n = bits.len();
    let ct = dir.join("ciphertext.bin");
    let setup = dir.join("setup");
    let packet = dir.join("selected");
    let binding = StatementBinding::DynamicInput;
    if action == "produce" {
        let seed = rand::random::<[u8; 32]>();
        let sink = Sink(BufWriter::with_capacity(
            1 << 20,
            fs::File::create_new(&ct).unwrap(),
        ));
        let mode = GarbleMode::<AesCcrGateHasher, Sink>::new_with_seed(CAP, seed, sink);
        let salt = mode.gate_hasher_seed().to_u128();
        let g: StreamingResult<GarbleMode<AesCcrGateHasher, Sink>, _, Vec<GarbledWire>> =
            CircuitBuilder::run_streaming(GIn(n), mode, |ctx, w| {
                vec![verify_spartan_whir(ctx, spec, &binding, w)]
            });
        let nf = g.gate_count.nonfree_gate_count();
        let physical = fs::metadata(ct).unwrap().len();
        println!("geometry nonfree={nf} bytes={physical}");
        // GSV counts unreachable destinations but emits no table for them.
        assert_eq!(nf, 334_211_684);
        assert_eq!(physical, 334_211_436 * 16);
        let mut pre = BufWriter::new(fs::File::create_new(setup).unwrap());
        for v in [
            salt,
            g.true_wire_constant.select(true).to_u128(),
            g.false_wire_constant.select(false).to_u128(),
        ] {
            pre.write_all(&v.to_le_bytes()).unwrap();
        }
        for (i, wire) in g
            .input_wire_values
            .iter()
            .chain(g.output_value.iter())
            .enumerate()
        {
            for b in [false, true] {
                pre.write_all(&label_hash(salt, i, b, wire.select(b)))
                    .unwrap();
            }
        }
        pre.flush().unwrap();
        let elapsed = start.elapsed().as_millis();
        // Local controller authenticates and records the complete setup
        // before allowing selection. No label pair is sent to the evaluator.
        fs::File::create_new(dir.join("ready")).unwrap();
        let wait = Instant::now();
        while !dir.join("committed").exists() {
            assert!(wait.elapsed().as_secs() < 300);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let selection = Instant::now();
        let mut out = BufWriter::new(fs::File::create_new(packet).unwrap());
        for (wire, b) in g.input_wire_values.iter().zip(bits) {
            out.write_all(&wire.select(b).to_u128().to_le_bytes())
                .unwrap();
        }
        out.flush().unwrap();
        println!("selection_us={}", selection.elapsed().as_micros());
        println!(
            "produce nonfree={nf} garble_setup_ms={elapsed} total_us={}",
            start.elapsed().as_micros()
        );
    } else {
        assert_eq!(action, "evaluate");
        let mut pre = BufReader::new(fs::File::open(setup).unwrap());
        let [salt, t, f] = std::array::from_fn(|_| u128::from_le_bytes(take(&mut pre)));
        let mut labels = BufReader::new(fs::File::open(packet).unwrap());
        let mut active = Vec::with_capacity(n);
        for (i, b) in bits.into_iter().enumerate() {
            let label = S::from_u128(u128::from_le_bytes(take(&mut labels)));
            let pair = [take::<32>(&mut pre), take::<32>(&mut pre)];
            assert!(
                pair[b as usize] == label_hash(salt, i, b, label),
                "selected input mismatch"
            );
            active.push(EvaluatedWire::new(label, b));
        }
        let outputs = [take::<32>(&mut pre), take::<32>(&mut pre)];
        assert_eq!(
            pre.read(&mut [0]).unwrap() + labels.read(&mut [0]).unwrap(),
            0
        );
        let label_us = start.elapsed().as_micros();
        let src = Source(BufReader::with_capacity(
            1 << 20,
            fs::File::open(ct).unwrap(),
        ));
        let e: StreamingResult<EvaluateMode<AesCcrGateHasher, Source>, _, Vec<EvaluatedWire>> =
            CircuitBuilder::streaming_evaluation(
                Selected(active),
                CAP,
                t,
                f,
                AesCcrGateHasher::new(S::from_u128(salt)),
                src,
                |ctx, w| vec![verify_spartan_whir(ctx, spec, &binding, w)],
            );
        let label = e.output_value[0].active_label;
        let [reject, accept] =
            [false, true].map(|b| outputs[b as usize] == label_hash(salt, n, b, label));
        assert!(accept ^ reject);
        assert_eq!(accept, want);
        println!(
            "evaluate accept={accept} nonfree={} label_us={label_us} total_ms={}",
            e.gate_count.nonfree_gate_count(),
            start.elapsed().as_millis()
        );
    }
}
