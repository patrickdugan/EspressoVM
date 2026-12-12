use super::*;
#[path="replay.rs"]
mod replay;
#[path="wiring.rs"]
mod wiring;
#[path="matrix.rs"]
mod matrix;
#[allow(dead_code)]
#[path="local_record.rs"]
mod local;
use local::{RecordingChallenger,TranscriptOp as Op};

fn boundaries(ops:&[Op], depth:usize) {
    for (i,op) in ops.iter().enumerate() {
        match op {
            Op::Forked{label,ops:child}=>{
                assert!(matches!(&ops[i-2..i],[Op::SqueezeScalar,Op::SqueezeScalar]));
                assert!(matches!(&child[..2],[Op::ObserveScalar,Op::ObserveScalar]));
                assert!(matches!(&child[child.len()-2..],[Op::SqueezeScalar,Op::SqueezeScalar]));
                eprintln!("PQGC06 fork depth={depth} index={i} label_hex={} ops={}",hex(label),child.len());
                boundaries(child,depth+1);
            },
            Op::Merge{fork}=>{
                assert!(matches!(&ops[i+1..i+3],[Op::ObserveScalar,Op::ObserveScalar]));
                eprintln!("PQGC06 merge depth={depth} index={i} fork={fork}");
            },
            _=>()
        }
    }
}
pub(super) fn record(e:&Engine,s:&Instance,p:&Proof){
    let u=UnionInstance::new(&e.registry,vec![s.rows.len()]);
    let c=s.circuit(&e.registry);
    let new=|| RecordingChallenger::new(FsChallenger::new(DOMAIN));
    let mut prefix=new();
    u.bind_statement_circuit(&mut prefix,&p.1,&c.digest(),&s.public);
    let mut tape=new();
    verify_ligerito_union_circuit(&u,&c,&s.public,&[e.block.csc_lincheck_circuit()],
        &p.1,&p.0,&params(&u),&mut tape).unwrap();
    let shape=tape.shape();
    assert!(shape.ops().starts_with(prefix.shape().ops()));
    assert!(tape.payloads().starts_with(prefix.payloads()));
    assert!(tape.values().starts_with(prefix.values()));
    let public=flock_core::union::publics_digest(&s.public);
    assert_eq!(hex(&public),"442c36a1639861fbdf7215cd47812e3c325d4fd04ff41ec29477bd91e6e56c20");
    assert_eq!(hex(&c.digest()),"8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1");
    let mut bytes=Vec::new();
    for w in &s.public {
        bytes.extend(w.lo.to_le_bytes());
        bytes.extend(w.hi.to_le_bytes());
    }
    assert!(boolean::public_digest(&bytes)==public);
    bytes[0]^=1;
    assert!(boolean::public_digest(&bytes)!=public);
    eprintln!("PQGC06 trace prefix={} ops={} shape={} values={} payloads={} challenges={} circuit={} public={}",
        prefix.shape().len(),shape.len(),shape.digest_hex(),tape.values().len(),
        tape.payloads().len(),tape.challenges().len(),hex(&c.digest()),hex(&public));
    boundaries(shape.ops(),0);
    let random=replay::check(&tape);
    assert!(wiring::check(&c,s,p,&random));
    let mut bad=p.clone();
    bad.0.wiring.gkr.layers[4].rounds[2].0.lo^=1;
    assert!(!wiring::check(&c,s,&bad,&random));
    for i in 0..19 {
        let mut bad=p.clone();
        bad.0.wiring.gather[i].lo^=1;
        assert!(!wiring::check(&c,s,&bad,&random));
    }
    eprintln!("PQGC06 boolean public_words=158 layers=12 rounds=66 gather=19 mutations=21");
    // Diagnostic extraction only, after successful nondeferred verification.
    let (_,work,_)=flock_core::verifier::verify_ligerito_union_circuit_deferred(
        &u,&c,&s.public,&[e.block.csc_lincheck_circuit()],&p.1,&p.0,&params(&u),
        &mut FsChallenger::new(DOMAIN)).unwrap();
    let a=work.boolean.unwrap();
    a.check(&u,&[e.block.csc_lincheck_circuit()]).unwrap();
    matrix::check(&e.block,&a,p,tape.challenges());
}
