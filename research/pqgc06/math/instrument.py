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
after(core / "lincheck/union.rs", "running = einf * r * r + c1 * r + e0;",
      "crate::product_gkr::capture(&[running]);")
with g.open("a") as out:
    out.write("""
thread_local! {
    static CHECKS: std::cell::RefCell<Vec<F128>> = Default::default();
}
pub(crate) fn capture(xs:&[F128]) {
    CHECKS.with_borrow_mut(|v|v.extend_from_slice(xs));
}
pub fn drain_checks()->Vec<F128> {
    CHECKS.take()
}
""")

# ProductMismatch returns before merge_child. Preserve precisely the fork
# through the two top-product absorbs without synthesizing a closing digest.
rec = ex / "local_record.rs"
after(rec, "self.inner.observe_f128(value);", """
        if let Some(at)=self.fork {
            if self.challenges.len()==2 {
                ABORT.with_borrow_mut(|v|*v=Some((at,self.ops.clone(),self.values.clone(),
                    self.payloads.clone(),self.challenges.clone())));
            }
        }""")
with rec.open("a") as out:
    out.write("""
thread_local! {
    static ABORT: std::cell::RefCell<Option<(ForkedAt,Vec<TranscriptOp>,Vec<F128>,
        Vec<Vec<u8>>,Vec<F128>)>> = Default::default();
}
impl<Ch:Challenger> RecordingChallenger<Ch>{
    pub fn clear_snapshot(){ABORT.take();}
    pub fn splice_aborted(&mut self){
        let (at,ops,v,p,c)=ABORT.take().unwrap();
        let TranscriptOp::Forked{ops:slot,..}=&mut self.ops[at.slot] else {panic!()};
        assert!(slot.is_empty());
        *slot=ops;
        self.values.splice(at.value_base..at.value_base,v);
        self.payloads.splice(at.payload_base..at.payload_base,p);
        self.challenges.splice(at.challenge_base..at.challenge_base,c);
    }
}
""")
