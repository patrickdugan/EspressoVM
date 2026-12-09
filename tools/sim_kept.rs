use std::collections::HashMap;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        // SplitMix64 deterministic PRNG
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn sample_distinct(&mut self, n: usize, h: usize) -> Vec<usize> {
        let mut arr: Vec<usize> = (0..n).collect();
        for i in 0..h {
            let j = i + (self.next_u64() as usize % (n - i));
            arr.swap(i, j);
        }
        arr.truncate(h);
        arr
    }
}

#[derive(Clone, Copy)]
struct Ev {
    typ: u8, // 0='T', 1='l', 2='f'
    g: usize,
    above: usize,
    pos: usize,
}

struct Layout {
    ev: Vec<Ev>,
    cp: Vec<Vec<usize>>,
    joins: Vec<u8>,
    h: usize,
    last: Vec<usize>,
    inner: Vec<bool>,
}

fn prep(sched: &str, joins_s: &str) -> Layout {
    let joins: Vec<u8> = joins_s.bytes().collect();
    let m: Vec<usize> = joins.iter().map(|&c| if c == b'2' { 2 } else { 3 }).collect();
    let mut st: Vec<(usize, usize)> = Vec::new();
    let mut ev: Vec<Ev> = Vec::new();
    let mut pos = 0usize;
    let mut cp_map: Vec<Vec<usize>> = vec![vec![0; 3]; joins.len()];
    for b in sched.bytes() {
        if b >= b'A' && b <= b'D' {
            let g = (b - b'A') as usize;
            for j in 0..m[g] { st.push((g, j)); }
            ev.push(Ev { typ: 0, g, above: st.len(), pos: 0 });
        } else if b == b'l' {
            let (g, j) = st.pop().unwrap();
            ev.push(Ev { typ: 1, g, above: st.len(), pos });
            cp_map[g][j] = pos;
            pos += 1;
        } else {
            ev.push(Ev { typ: 2, g: 0, above: st.len(), pos });
            pos += 1;
        }
    }
    let mut cp = Vec::new();
    for g in 0..joins.len() {
        cp.push(cp_map[g][0..m[g]].to_vec());
    }
    let mut last = vec![0usize; joins.len()];
    let mut tev = vec![0usize; joins.len()];
    for (i, e) in ev.iter().enumerate() {
        if e.typ == 0 { tev[e.g] = i; }
        if e.typ == 1 { last[e.g] = i; }
    }
    let mut inner = vec![true; joins.len()];
    for g in 0..joins.len() {
        for k in (tev[g]+1)..last[g] {
            if ev[k].typ == 0 { inner[g] = false; break; }
        }
    }
    Layout { ev, cp, joins, h: pos, last, inner }
}

#[inline]
fn join_val(kind: u8, w0: i32, w1: i32, w2: i32) -> i32 {
    match kind {
        b'2' => (w0 - w1).abs(),
        b'3' => w0 + w1 - w2,
        b'4' => w0 - w1 + w2,
        _ => panic!(),
    }
}

fn solve_tags(l: &Layout, n: usize, by_pos: &[usize]) -> Option<Vec<usize>> {
    let mut is_open = vec![false; n];
    for &o in by_pos { is_open[o] = true; }
    let mut pool: Vec<usize> = (0..n).collect();
    let mut trank: Vec<(usize, usize)> = vec![(0, 0); l.joins.len()];
    let mut w: Vec<i32> = vec![0; l.h];
    let mut tags: Vec<usize> = vec![0; l.joins.len()];

    fn go(
        l: &Layout, i: usize, pool: &mut Vec<usize>, is_open: &[bool],
        by_pos: &[usize], trank: &mut [(usize, usize)], w: &mut [i32], tags: &mut [usize],
    ) -> bool {
        if i == l.ev.len() { return true; }
        let e = l.ev[i];
        if e.typ == 0 {
            let g = e.g;
            let mut cands: Vec<usize> = Vec::new();
            if l.inner[g] {
                let mut pp = pool.clone();
                let m = l.cp[g].len();
                let mut r0 = [0i32; 3];
                let mut oo = [0usize; 3];
                let mut ab = [0i32; 3];
                let mut j_idx = 0usize;
                for k in (i+1)..=l.last[g] {
                    let e2 = l.ev[k];
                    let o = by_pos[e2.pos];
                    let Some(idx) = pp.iter().position(|&x| x == o) else { return false; };
                    if e2.typ == 1 && e2.g == g {
                        // Find j such that cp[g][j] == e2.pos
                        let j = l.cp[g].iter().position(|&p| p == e2.pos).unwrap();
                        r0[j] = idx as i32;
                        oo[j] = o;
                        ab[j] = e2.above as i32;
                        j_idx += 1;
                    }
                    pp.remove(idx);
                }
                let _ = j_idx;
                for mask in 0..(1usize << m) {
                    let mut args = [0i32; 3];
                    for q in 0..m {
                        args[q] = r0[q] - ((mask >> q) & 1) as i32 + ab[q];
                    }
                    let big_r = join_val(l.joins[g], args[0], args[1], args[2]) - e.above as i32;
                    if big_r >= 0 && (big_r as usize) < pool.len() {
                        let t = pool[big_r as usize];
                        if !is_open[t] && (0..m).all(|q| (t < oo[q]) == (((mask >> q) & 1) != 0)) {
                            cands.push(t);
                        }
                    }
                }
            } else {
                for &t in pool.iter() {
                    if !is_open[t] { cands.push(t); }
                }
            }
            for t in cands {
                let r = pool.iter().position(|&x| x == t).unwrap();
                pool.remove(r);
                trank[g] = (r, e.above);
                tags[g] = t;
                let ok = go(l, i+1, pool, is_open, by_pos, trank, w, tags);
                pool.insert(r, t);
                if ok { return true; }
            }
            false
        } else {
            let o = by_pos[e.pos];
            let Some(r) = pool.iter().position(|&x| x == o) else { return false; };
            w[e.pos] = (r + e.above) as i32;
            pool.remove(r);
            let mut ok = true;
            if e.typ == 1 && i == l.last[e.g] {
                let (tr, tab) = trank[e.g];
                let cp = &l.cp[e.g];
                let w0 = w[cp[0]];
                let w1 = w[cp[1]];
                let w2 = if cp.len() == 3 { w[cp[2]] } else { 0 };
                if join_val(l.joins[e.g], w0, w1, w2) - tab as i32 != tr as i32 { ok = false; }
            }
            let res = if ok { go(l, i+1, pool, is_open, by_pos, trank, w, tags) } else { false };
            pool.insert(r, o);
            res
        }
    }

    if go(l, 0, &mut pool, &is_open, by_pos, &mut trank, &mut w, &mut tags) {
        Some(tags)
    } else {
        None
    }
}

fn arrangements(l: &Layout, n: usize, opens: &[usize], tags: &[usize], cap: usize) -> usize {
    let mut pool: Vec<usize> = (0..n).collect();
    let mut usedo = vec![false; opens.len()];
    let mut usedt = vec![false; tags.len()];
    let mut trank: Vec<(usize, usize)> = vec![(0, 0); l.joins.len()];
    let mut w: Vec<i32> = vec![0; l.h];
    let mut found = 0usize;

    fn go(
        l: &Layout, i: usize, pool: &mut Vec<usize>,
        opens: &[usize], tags: &[usize], usedo: &mut [bool], usedt: &mut [bool],
        trank: &mut [(usize, usize)], w: &mut [i32], cap: usize, found: &mut usize,
    ) {
        if *found > cap { return; }
        if i == l.ev.len() { *found += 1; return; }
        let e = l.ev[i];
        if e.typ == 0 {
            for ti in 0..tags.len() {
                if usedt[ti] { continue; }
                let t = tags[ti];
                let Some(r) = pool.iter().position(|&x| x == t) else { continue; };
                usedt[ti] = true;
                pool.remove(r);
                trank[e.g] = (r, e.above);
                go(l, i+1, pool, opens, tags, usedo, usedt, trank, w, cap, found);
                pool.insert(r, t);
                usedt[ti] = false;
                if *found > cap { return; }
            }
        } else {
            for oi in 0..opens.len() {
                if usedo[oi] { continue; }
                let o = opens[oi];
                let Some(r) = pool.iter().position(|&x| x == o) else { continue; };
                w[e.pos] = (r + e.above) as i32;
                if e.typ == 1 && i == l.last[e.g] {
                    let (tr, tab) = trank[e.g];
                    let cp = &l.cp[e.g];
                    let w0 = w[cp[0]];
                    let w1 = w[cp[1]];
                    let w2 = if cp.len() == 3 { w[cp[2]] } else { 0 };
                    if join_val(l.joins[e.g], w0, w1, w2) - tab as i32 != tr as i32 { continue; }
                }
                usedo[oi] = true;
                pool.remove(r);
                go(l, i+1, pool, opens, tags, usedo, usedt, trank, w, cap, found);
                pool.insert(r, o);
                usedo[oi] = false;
                if *found > cap { return; }
            }
        }
    }
    go(l, 0, &mut pool, opens, tags, &mut usedo, &mut usedt, &mut trank, &mut w, cap, &mut found);
    found
}

fn main() {
    let cases = [
        ("published_422_n113", 113usize, "AllBlCllllf", "422", 1usize, 20000usize),
        ("reduced_422_n74",    74,  "AllBlCllllf",  "422", 1, 20000),
        ("published_224_n113", 113, "AlBllCllllf",  "224", 2, 20000),
        ("reduced_224_n74",    74,  "AlBllCllllf",  "224", 2, 20000),
        ("published_424_n82",  82,  "AllBlClllllf", "424", 4, 10000),
        ("reduced_424_n56",    56,  "AllBlClllllf", "424", 4, 10000),
        ("reduced_424_n48",    48,  "AllBlClllllf", "424", 4, 10000),
    ];
    for (name, n, sched, joins, cap, runs) in cases {
        let l = prep(sched, joins);
        let mut rng = Rng(20261209);
        let mut hist: HashMap<usize, usize> = HashMap::new();
        for _ in 0..runs {
            let entries = rng.sample_distinct(n, l.h);
            let a = match solve_tags(&l, n, &entries) {
                None => 0,
                Some(tags) => arrangements(&l, n, &entries, &tags, cap),
            };
            let k = if a <= cap { a } else { cap + 1 };
            *hist.entry(k).or_insert(0) += 1;
        }
        let kept_cnt: usize = (1..=cap).map(|k| *hist.get(&k).unwrap_or(&0)).sum();
        let kept = kept_cnt as f64 / runs as f64;
        let z = 1.959963984540054f64;
        let denom = 1.0 + z * z / runs as f64;
        let center = (kept + z * z / (2.0 * runs as f64)) / denom;
        let half = z * ((kept * (1.0 - kept) + z * z / (4.0 * runs as f64)) / runs as f64).sqrt() / denom;
        let hvec: Vec<usize> = (0..=(cap+1)).map(|k| *hist.get(&k).unwrap_or(&0)).collect();
        println!("{:20} n={:3} cap={} runs={:5} kept={:.5} [{:.5}, {:.5}] hist={:?}",
            name, n, cap, runs, kept, (center - half).max(0.0), (center + half).min(1.0), hvec);
    }
}


