"""Insert read-only checkpoints into a disposable, pinned Flock checkout."""
from pathlib import Path
import sys


def after(path, needle, insertion):
    text = path.read_text()
    if text.count(needle) != 1:
        raise ValueError((path, needle))
    path.write_text(text.replace(needle, needle + "\n" + insertion))


core = Path(sys.argv[1]) / "crates/flock-core/src"
ex = Path(sys.argv[2])
after(ex / "main.rs", "let proving = start.elapsed().as_micros();",
      "let p = roundtrip(name,&p);")
after(ex / "main.rs", "let verifying = start.elapsed().as_micros();",
      'trace::record(name,&engine,&verifier,&p,result.is_ok());')
g = core / "product_gkr.rs"
after(g, "let mut c_run = claim_l + lambda * claim_r;", "capture(&[c_run]);")
after(g, "c_run = g0 * one_plus_rho + g1 * rho + g_inf * rho * one_plus_rho;",
      "capture(&[g0,c_run]);")
after(g, "let gate = vl0 * vl1 + lambda * (vr0 * vr1);", "capture(&[gate]);")
after(g, "let c_k = nonces.sample(ch, grinding.close_bits)?;\n        let one_plus_c = F128::ONE + c_k;\n        claim_l = one_plus_c * vl0 + c_k * vl1;\n        claim_r = one_plus_c * vr0 + c_k * vr1;\n        r_prime.push(c_k);",
      "capture(&[claim_l,claim_r]);")
after(core / "zerocheck.rs", "let mut c_running = combined_at_z + computed_c_eval;",
      "crate::product_gkr::capture(&[c_running]);")
after(core / "zerocheck.rs", "c_running = g0 * one_plus_rho + g1 * rho + g_inf * rho * one_plus_rho;",
      "crate::product_gkr::capture(&[g0,c_running]);")
after(core / "lincheck/union.rs", "running = einf * r * r + c1 * r + e0;",
      "crate::product_gkr::capture(&[running]);")
after(core / "pcs.rs", "let mut running = target;",
      "crate::product_gkr::capture(&[rs_outputs[0].sumcheck_claim,rs_outputs[1].sumcheck_claim,target]);")
after(core / "pcs.rs", "running = fold_round_claim(running, g_one, g_inf, r);",
      "crate::product_gkr::capture(&[running]);")
after(core / "pcs.rs", "if running != proof.q_eval * v {\n        return Err(PcsOpenError::VirtualOpen);\n    }",
      "crate::product_gkr::capture(&[v]);")
with g.open("a") as out:
    out.write("""
static CHECKS: std::sync::Mutex<Vec<F128>> = std::sync::Mutex::new(Vec::new());
pub(crate) fn capture(xs:&[F128]) {
    CHECKS.lock().unwrap().extend_from_slice(xs);
}
pub fn drain_checks()->Vec<F128> {
    std::mem::take(&mut *CHECKS.lock().unwrap())
}
""")

# ProductMismatch returns before merge_child. Preserve precisely the fork
# through the two top-product absorbs without synthesizing a closing digest.
rec = ex / "local_record.rs"
after(rec, "self.inner.observe_f128(value);", """
        if let Some(at)=self.fork {
            if self.challenges.len()==2 {
                *ABORT.lock().unwrap()=Some((at,self.ops.clone(),self.values.clone(),
                    self.payloads.clone(),self.challenges.clone()));
            }
        }""")
with rec.open("a") as out:
    out.write("""
static ABORT: std::sync::Mutex<Option<(ForkedAt,Vec<TranscriptOp>,Vec<F128>,
        Vec<Vec<u8>>,Vec<F128>)>> = std::sync::Mutex::new(None);
impl<Ch:Challenger> RecordingChallenger<Ch>{
    pub fn clear_snapshot(){ABORT.lock().unwrap().take();}
    pub fn splice_aborted(&mut self){
        let (at,ops,v,p,c)=ABORT.lock().unwrap().take().unwrap();
        let TranscriptOp::Forked{ops:slot,..}=&mut self.ops[at.slot] else {panic!()};
        assert!(slot.is_empty());
        *slot=ops;
        self.values.splice(at.value_base..at.value_base,v);
        self.payloads.splice(at.payload_base..at.payload_base,p);
        self.challenges.splice(at.challenge_base..at.challenge_base,c);
    }
}
""")

# Collect separately so the original tape digests stay comparable.
def capture_after(file, function, needle, values):
    path = core / file
    text = path.read_text()
    start = text.index("fn " + function + "<")
    stop = text.index("\n}", start)
    region = text[start:stop]
    if region.count(needle) != 1:
        raise ValueError((file, function, needle))
    mark = "crate::product_gkr::capture_assist(" + values + ");"
    path.write_text(text[:start] + region.replace(needle, needle+"\n"+mark) + text[stop:])


with g.open("a") as out:
    out.write("""
static ASSIST: std::sync::Mutex<Vec<F128>> = std::sync::Mutex::new(Vec::new());
pub(crate) fn capture_assist(xs:&[F128]) {
    ASSIST.lock().unwrap().extend_from_slice(xs);
}
pub fn drain_assist()->Vec<F128> {
    std::mem::take(&mut *ASSIST.lock().unwrap())
}
""")

capture_after("pcs.rs", "verify_batch_merged_core",
              'let mut ch_a = challenger.fork(b"flock-par-assist-v1");',
              "&coeffs.concat()")
j = "pcs/jagged.rs"
mp = "verify_multipoint_twisted_core"
anchor = "verify_frobenius_assist_core"
capture_after(j, mp, "let mut point = Vec::with_capacity(m);", "&[running]")
capture_after(j, mp, "running = fold_round_claim(running, g_one, g_inf, r);", "&[running]")
capture_after(j, mp, "let mut assist_out: Option<AssistDefer> = None;", "&[g_at,e_at]")
capture_after(j, anchor, "claim = fold_round_claim(claim, g_one, g_inf, r);", "&[claim]")
capture_after(j, anchor, "let expect = parts.iter().fold(F128::ZERO, |a, &(c, _)| a + c);",
              "&parts.iter().flat_map(|&(c,w)| [c,w]).collect::<Vec<_>>()")

# The split verifier executes between the assist child and its merge.
ext = core / "pcs/ligerito/extension.rs"
text = ext.read_text()
start = text.index("fn recursive_verifier_with_basis_succinct<")
stop = text.index("\n}", start)
body = text[start:stop]
for marker, count, names in [
    ("let mut claim = F256::from(target);", 1, ["claim"]),
    ("claim += F256::from(beta * y);", 3, ["claim"]),
    ("claim = quad.eval(challenge);", 2, ["claim"]),
    ("claim += enforced_0 * beta_0;", 1, ["enforced_0", "claim"]),
    ("claim += enforced * beta;", 2, ["enforced", "claim"]),
    ("let residual_claim = split_inner_product(&proof.final_proof.yr, &final_basis);",
     1, ["residual_claim"]),
]:
    if body.count(marker) != count:
        raise ValueError(marker)
    lines = [f"crate::product_gkr::capture_assist(&{v}.coordinates());" for v in names]
    body = body.replace(marker, marker+"\n"+"\n".join(lines))
body = body.replace("let final_basis = split_basis(&residual);", """
    for v in &residual {crate::product_gkr::capture_assist(&v.coordinates());}
    let final_basis = split_basis(&residual);
""")
ext.write_text(text[:start]+body+text[stop:])
