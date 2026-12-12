//! Add circuit-specific rows in the unused tail of each SHA-256 block.
//! C is identity. Each row defines z[i] = parity(A[i]) & parity(B[i]).
use flock_core::{
    field::F128,
    lincheck::pack_z_lincheck_from_packed,
    r1cs::{BlockR1cs, SparseBinaryMatrix},
};
use flock_prover::{r1cs_hashes::sha2, schedule::IoWord};
use sha2::{K, K_LOG, Z_CONST_POS as ONE};

pub const NU: usize = 7;
pub const TAG: &[u8; 16] = b"ESPQGCSTMTv1\0\0\0\0";
const BASE: usize = sha2::USEFUL_BITS.div_ceil(128);
const NUM: usize = BASE + 3;
const COPY: usize = NUM + 6;
const FLAGS: usize = COPY + 1;
pub const REQUIRED: u64 = 0x1ff;
pub type Compression = ([u32; 8], [u32; 16]);

pub fn schema() -> Vec<IoWord> {
    let mut io = vec![IoWord::input(0), IoWord::input(1)];
    io.extend((4..8).map(IoWord::input));
    io.extend((NUM..=COPY).map(IoWord::input));
    io.extend((2..4).map(IoWord::output));
    // Slots 15,16 = digest in canonical byte order, 17 = domain,
    // 6..11 = amounts and delays, 12 = equality relay, 18 = checks.
    io.extend((BASE..NUM).map(IoWord::output));
    io.push(IoWord::output(FLAGS));
    io
}

type Bits = Vec<usize>;
struct Tail {
    a: Vec<Bits>,
    b: Vec<Bits>,
    next: usize,
}

impl Tail {
    fn linear(&mut self, col: usize, support: Bits) {
        self.a[col] = support;
        self.b[col] = vec![ONE];
    }

    fn and(&mut self, x: Bits, y: Bits) -> usize {
        let i = self.next;
        self.next += 1;
        self.a[i] = x;
        self.b[i] = y;
        i
    }

    // Ripple subtraction. borrow' = majority(!x, y, borrow)
    // = borrow XOR ((!x XOR borrow) AND (y XOR borrow)).
    fn sub(&mut self, x: &[usize], y: &[usize]) -> (Bits, usize) {
        assert_eq!(x.len(), y.len());
        let mut borrow = FLAGS * 128 + 127; // forced zero
        let mut diff = Vec::new();
        for (&l, &r) in x.iter().zip(y) {
            let bit = self.next;
            self.next += 1;
            self.linear(bit, vec![l, r, borrow]);
            diff.push(bit);
            let aux = self.and(vec![ONE, l, borrow], vec![r, borrow]);
            let next = self.next;
            self.next += 1;
            self.linear(next, vec![borrow, aux]);
            borrow = next;
        }
        (diff, borrow)
    }

    fn positive(&mut self, x: &[usize]) -> Bits {
        let mut zero = ONE;
        for &v in x {
            zero = self.and(vec![zero], vec![ONE, v]);
        }
        vec![ONE, zero]
    }
}

pub fn matrices() -> BlockR1cs {
    let mut block = sha2::build_block_r1cs(NU);
    let mut t = Tail {
        a: (*block.a_0.rows).clone(),
        b: (*block.b_0.rows).clone(),
        next: (FLAGS + 1) * 128,
    };
    for bit in 0..256 {
        t.linear(BASE * 128 + bit, vec![sha2::H_OUT_BASE + (bit ^ 24)]);
    }
    for bit in 0..128 {
        if TAG[bit / 8] >> (bit % 8) & 1 != 0 {
            t.linear((BASE + 2) * 128 + bit, vec![ONE]);
        }
    }
    let mut words = Vec::new();
    for (n, width) in [64, 64, 64, 64, 16, 16, 128].into_iter().enumerate() {
        let base = (NUM + n) * 128;
        let bits: Bits = (base..base + width).collect();
        for &i in &bits {
            t.linear(i, vec![i]);
        }
        words.push(bits);
    }
    let [pay, funded, recovery, max_fee, delay, window, _]: [Bits; 7] = words.try_into().unwrap();
    let mut checks = Vec::new();
    for value in [&pay, &recovery] {
        checks.push(t.positive(value));
        checks.push(vec![t.sub(value, &funded).1]); // value < funded
        let fee = t.sub(&funded, value).0;
        checks.push(vec![ONE, t.sub(&max_fee, &fee).1]);
    }
    checks.push(t.positive(&window));
    checks.push(vec![ONE, t.sub(&delay, &window).1]);
    checks.push(t.positive(&funded));
    for (i, check) in checks.into_iter().enumerate() {
        t.linear(FLAGS * 128 + i, check);
    }
    block.useful_bits = t.next;
    block.a_0 = SparseBinaryMatrix::new(K, K, t.a);
    block.b_0 = SparseBinaryMatrix::new(K, K, t.b);
    block
}

type Witness = (Vec<F128>, Vec<F128>, Vec<F128>, Vec<u8>);

fn bit(words: &[F128], row: usize, col: usize) -> bool {
    let w = words[((col / 128) << NU) + row];
    ((if col % 128 < 64 { w.lo } else { w.hi }) >> (col % 64)) & 1 != 0
}
fn set(words: &mut [F128], row: usize, col: usize, value: bool) {
    let w = &mut words[((col / 128) << NU) + row];
    let half = if col % 128 < 64 { &mut w.lo } else { &mut w.hi };
    let mask = 1u64 << (col % 64);
    *half = (*half & !mask) | (u64::from(value) << (col % 64));
}

pub fn witness(
    block: &BlockR1cs,
    rows: &[Compression],
    numbers: [F128; 6],
    relay: &[F128],
) -> Witness {
    let (mut z, mut a, mut b, _) = sha2::generate_witness_batch_major_partial(rows, NU);
    assert!(relay.len() <= rows.len());
    for row in 0..rows.len() {
        for (i, w) in numbers.iter().enumerate() {
            z[((NUM + i) << NU) + row] = *w;
        }
        z[(COPY << NU) + row] = relay.get(row).copied().unwrap_or(F128::ZERO);
        // Flags depend on the ripple rows, so evaluate them last.
        for col in (BASE * 128..FLAGS * 128)
            .chain((FLAGS + 1) * 128..block.useful_bits)
            .chain(FLAGS * 128..(FLAGS + 1) * 128)
        {
            let eval = |support: &[usize]| support.iter().fold(false, |v, &i| v ^ bit(&z, row, i));
            let x = eval(&block.a_0.rows[col]);
            let y = eval(&block.b_0.rows[col]);
            set(&mut a, row, col, x);
            set(&mut b, row, col, y);
            set(&mut z, row, col, x & y);
        }
    }
    let mut row_major = vec![F128::ZERO; z.len()];
    for (i, w) in row_major.iter_mut().enumerate() {
        *w = z[((i % (K / 128)) << NU) + i / (K / 128)];
    }
    let stripe = pack_z_lincheck_from_packed(&row_major, NU + K_LOG, K_LOG);
    (z, a, b, stripe)
}
