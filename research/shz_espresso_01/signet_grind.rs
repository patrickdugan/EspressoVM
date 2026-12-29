// Zero-dependency multi-threaded SHA-256d BIP-325 Signet PoW grinder.
// Compiles cleanly with plain `rustc -O signet_grind.rs` on both Linux and Windows.
// Usage: signet_grind <76-byte-header-prefix-hex> <compact-bits-hex> [start_nonce]
use std::env;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline(always)]
fn sha256_compress(state: &mut [u32; 8], block: &[u32; 16]) {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(block);
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline(always)]
fn midstate_64(prefix: &[u8; 76]) -> [u32; 8] {
    let mut state = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut blk = [0u32; 16];
    for i in 0..16 {
        blk[i] = u32::from_be_bytes([prefix[i * 4], prefix[i * 4 + 1], prefix[i * 4 + 2], prefix[i * 4 + 3]]);
    }
    sha256_compress(&mut state, &blk);
    state
}

#[inline(always)]
fn sha256d_from_midstate(mid: &[u32; 8], tail3: &[u32; 3], nonce_le: u32) -> [u8; 32] {
    let mut s1 = *mid;
    let mut b1 = [0u32; 16];
    b1[0] = tail3[0];
    b1[1] = tail3[1];
    b1[2] = tail3[2];
    b1[3] = nonce_le.swap_bytes(); // SHA-256 reads header bytes big-endian
    b1[4] = 0x80000000;
    b1[15] = 640; // 80 bytes * 8 bits
    sha256_compress(&mut s1, &b1);

    let mut s2 = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut b2 = [0u32; 16];
    b2[..8].copy_from_slice(&s1);
    b2[8] = 0x80000000;
    b2[15] = 256; // 32 bytes * 8 bits
    sha256_compress(&mut s2, &b2);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s2[i].to_be_bytes());
    }
    out
}

fn compact_to_target_le(bits: u32) -> Result<[u8; 32], &'static str> {
    let mut t = [0u8; 32];
    let size = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if mantissa == 0 {
        return Err("zero compact target");
    }
    if (bits & 0x0080_0000) != 0 {
        return Err("negative compact target");
    }
    if size == 0 || size > 32 {
        return Err("compact target exponent out of range");
    }
    if size <= 3 {
        let shifted = mantissa >> (8 * (3 - size));
        let bytes = shifted.to_le_bytes();
        t[..3].copy_from_slice(&bytes[..3]);
    } else {
        let off = size - 3;
        let bytes = mantissa.to_le_bytes();
        t[off..off + 3].copy_from_slice(&bytes[..3]);
    }
    if t == [0u8; 32] {
        return Err("zero compact target");
    }
    Ok(t)
}

#[inline(always)]
fn hash_le_target(h: &[u8; 32], target: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if h[i] < target[i] {
            return true;
        }
        if h[i] > target[i] {
            return false;
        }
    }
    true
}

fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return Err("invalid hex string length or non-ascii characters");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex digit")?;
        out.push(b);
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: signet_grind <76B-prefix-hex> <bits-hex>");
        std::process::exit(2);
    }
    let raw = match decode_hex(&args[1]) {
        Ok(v) if v.len() == 76 => v,
        Ok(_) => {
            eprintln!("error: prefix must be exactly 76 bytes");
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let mut prefix = [0u8; 76];
    prefix.copy_from_slice(&raw);
    let bits = match u32::from_str_radix(&args[2], 16) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("error: invalid bits hex");
            std::process::exit(2);
        }
    };
    let target = match compact_to_target_le(bits) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: invalid compact bits: {e}");
            std::process::exit(2);
        }
    };
    let mid = midstate_64(&prefix);
    let tail3 = [
        u32::from_be_bytes([prefix[64], prefix[65], prefix[66], prefix[67]]),
        u32::from_be_bytes([prefix[68], prefix[69], prefix[70], prefix[71]]),
        u32::from_be_bytes([prefix[72], prefix[73], prefix[74], prefix[75]]),
    ];

    let nthreads = thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16);
    let found = Arc::new(AtomicBool::new(false));
    let winner = Arc::new(AtomicU64::new(u64::MAX));

    let mut handles = Vec::new();
    for tid in 0..nthreads {
        let found = Arc::clone(&found);
        let winner = Arc::clone(&winner);
        handles.push(thread::spawn(move || {
            let mut nonce = tid as u64;
            let stride = nthreads as u64;
            while nonce <= u32::MAX as u64 {
                if (nonce & 0x3fff) == (tid as u64) && found.load(Ordering::Relaxed) {
                    return;
                }
                let h = sha256d_from_midstate(&mid, &tail3, nonce as u32);
                if hash_le_target(&h, &target) {
                    if !found.swap(true, Ordering::SeqCst) {
                        winner.store(nonce, Ordering::SeqCst);
                    }
                    return;
                }
                nonce += stride;
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let w = winner.load(Ordering::SeqCst);
    if w == u64::MAX {
        std::process::exit(1);
    }
    let h = sha256d_from_midstate(&mid, &tail3, w as u32);
    let mut disp = h;
    disp.reverse();
    let hex_hash: String = disp.iter().map(|b| format!("{:02x}", b)).collect();
    println!("{} {}", w as u32, hex_hash);
}
