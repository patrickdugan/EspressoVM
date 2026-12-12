use super::*;
#[path="replay.rs"]
mod replay;
#[path="binding.rs"]
mod binding;
#[path="wiring.rs"]
mod wiring;
#[path="matrix.rs"]
mod matrix;
#[path="twisted.rs"]
mod twisted;
#[path="fast.rs"]
mod fast;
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
pub(super) fn record(name:&str,e:&Engine,s:&Instance,p:&Proof,accepted:bool){
    let u=UnionInstance::new(&e.registry,vec![s.rows.len()]);
    let c=s.circuit(&e.registry);
    let new=|| RecordingChallenger::new(FsChallenger::new(DOMAIN));
    let mut prefix=new();
    u.bind_statement_circuit(&mut prefix,&p.1,&c.digest(),&s.public);
    let mut tape=new();
    use flock_core::product_gkr::drain_checks;
    use flock_core::product_gkr::drain_assist;
    drain_checks();
    drain_assist();
    RecordingChallenger::<FsChallenger>::clear_snapshot();
    let verdict=verify_ligerito_union_circuit(&u,&c,&s.public,&[e.block.csc_lincheck_circuit()],
        &p.1,&p.0,&params(&u),&mut tape);
    assert_eq!(accepted,verdict.is_ok());
    if !accepted {
        assert_eq!(format!("{verdict:?}"),"Err(Wiring(Gkr(ProductMismatch)))");
        tape.splice_aborted();
    }
    let checkpoints=drain_checks();
    let assist=drain_assist();
    let shape=tape.shape();
    assert!(shape.ops().starts_with(prefix.shape().ops()));
    assert!(tape.payloads().starts_with(prefix.payloads()));
    assert!(tape.values().starts_with(prefix.values()));
    let public=flock_core::union::publics_digest(&s.public);
    if name=="valid0" {assert_eq!(hex(&public),"442c36a1639861fbdf7215cd47812e3c325d4fd04ff41ec29477bd91e6e56c20");}
    if accepted {assert_eq!(hex(&c.digest()),"8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1");}
    let mut bytes=Vec::new();
    for w in &s.public {
        bytes.extend(w.lo.to_le_bytes());
        bytes.extend(w.hi.to_le_bytes());
    }
    assert!(boolean::public_digest(&bytes)==public);
    let payloads=prefix.payloads();
    assert_eq!(payloads.len(),5);
    assert!(payloads[0]==u.registry().digest());
    assert!(payloads[1]==(s.rows.len() as u64).to_le_bytes());
    assert!(payloads[2]==p.1.cap.as_flattened());
    assert!(payloads[3]==c.digest());
    assert!(payloads[4]==boolean::public_digest(&bytes));
    assert!(matches!(prefix.shape().ops(),[Op::Label(a),Op::ObserveBytes(32),
        Op::ObserveBytes(8),Op::ObserveBytes(4096),Op::Label(b),
        Op::ObserveBytes(32),Op::ObserveBytes(32)]
        if a==b"flock-mixed-v1" && b==b"flock-circuit-stmt-v2"));
    bytes[0]^=1;
    assert!(boolean::public_digest(&bytes)!=public);
    eprintln!("PQGC06 trace prefix={} ops={} shape={} values={} payloads={} challenges={} circuit={} public={}",
        prefix.shape().len(),shape.len(),shape.digest_hex(),tape.values().len(),
        tape.payloads().len(),tape.challenges().len(),hex(&c.digest()),hex(&public));
    let mut h=Sha256::new();
    h.update(shape.digest_hex());
    for w in tape.values().iter().chain(tape.challenges()).chain(&checkpoints) {
        h.update(w.lo.to_le_bytes());
        h.update(w.hi.to_le_bytes());
    }
    for data in tape.payloads(){
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
    }
    eprintln!("tape {name} complete={accepted} checkpoints={} sha256={}",checkpoints.len(),hex(&h.finalize()));
    if accepted {boundaries(shape.ops(),0);}
    bytes[0]^=1;
    let inputs=vec![u.registry().digest().to_vec(),(s.rows.len() as u64).to_le_bytes().to_vec(),
        p.1.cap.as_flattened().to_vec(),c.digest().to_vec(),boolean::public_digest(&bytes).to_vec()];
    let (symbols,data)=binding::lower(&c,p,inputs.clone(),accepted);
    let (random,flat)=replay::check(&tape,&symbols,&data,accepted);
    // The streams must distinguish changes even with the original squeezes held fixed.
    let mut altered=p.clone();
    altered.0.wiring.gkr.top_lhs.lo^=1;
    altered.0.wiring.gkr.grinding_nonces[0]^=1;
    let (alt,other)=binding::lower(&c,&altered,inputs,accepted);
    assert_ne!(alt[2].resolve(&flat),symbols[2].resolve(&flat));
    assert!(other[5]!=data[5]);
    eprintln!("PQGC06 bound scalars={} payloads={} controls=2",symbols.len(),data.len());
    assert_eq!(checkpoints.len(),42+if accepted {199}else{0});
    if !accepted {
        assert!(assist.is_empty());
        assert_eq!(random.len(),2);
        assert_ne!(p.0.wiring.gkr.top_lhs,p.0.wiring.gkr.top_rhs);
        return;
    }
    matrix::zero(p,&flat,&checkpoints[..33],
        verdict.as_ref().unwrap().boolean.as_ref().unwrap());
    let claims=verdict.as_ref().unwrap().boolean.as_ref().unwrap();
    assert!(u.zeroed_columns().is_empty());
    let start=Instant::now();
    let (assist,fast_checks)=assist.split_at(312);
    let v=twisted::check(p,&flat,assist,claims,&c,&u.jagged_heights(),&random);
    assert_eq!(v,checkpoints[240].lo as u128 | ((checkpoints[240].hi as u128)<<64));
    let mut digest=Sha256::new();
    for w in assist {
        digest.update(w.lo.to_le_bytes());
        digest.update(w.hi.to_le_bytes());
    }
    eprintln!("assist {name} checkpoints={} sha256={} elapsed_us={}",
        assist.len(),hex(&digest.finalize()),start.elapsed().as_micros());
    matrix::merged(p,&flat,&checkpoints[222..240],v,
        verdict.as_ref().unwrap().boolean.as_ref().unwrap());
    let start=Instant::now();
    fast::check(p,&params(&u),&flat,fast_checks,name=="valid0");
    let mut digest=Sha256::new();
    for w in fast_checks {
        digest.update(w.lo.to_le_bytes());
        digest.update(w.hi.to_le_bytes());
    }
    eprintln!("split {name} sha256={} elapsed_us={}",hex(&digest.finalize()),start.elapsed().as_micros());
    let checkpoints=&checkpoints[33..222];
    let (_,work,sigma)=flock_core::verifier::verify_ligerito_union_circuit_deferred(
        &u,&c,&s.public,&[e.block.csc_lincheck_circuit()],&p.1,&p.0,&params(&u),
        &mut FsChallenger::new(DOMAIN)).unwrap();
    assert!(sigma.check(&c));
    assert!(wiring::check(&c,s,p,&random,Some((&sigma,&checkpoints[9..]))));
    export(name,&c,s,p,&random,&checkpoints[9..]);
    let mut bad=p.clone();
    bad.0.wiring.gkr.layers[4].rounds[2].0.lo^=1;
    assert!(!wiring::check(&c,s,&bad,&random,None));
    for i in 0..19 {
        let mut bad=p.clone();
        bad.0.wiring.gather[i].lo^=1;
        assert!(!wiring::check(&c,s,&bad,&random,None));
    }
    eprintln!("PQGC06 boolean public_words=158 layers=12 rounds=66 gather=19 mutations=21");
    let a=work.boolean.unwrap();
    a.check(&u,&[e.block.csc_lincheck_circuit()]).unwrap();
    matrix::check(&e.block,&a,p,&flat,&checkpoints[..9]);
}

// Ephemeral, fixed-profile input to the GSV differential.
fn export(name:&str,c:&Circuit,s:&Instance,p:&Proof,random:&[u128],native:&[F128]){
    let mask=c.live_mask();
    let mut data=Vec::new();
    for (i,&v) in c.sigma().iter().enumerate(){
        let x=if mask.is_live(i){u16::try_from(v).unwrap()}else{u16::MAX};
        data.extend(x.to_le_bytes());
    }
    for r in random {data.extend(r.to_le_bytes());}
    let mut word=|w:F128|{
        data.extend(w.lo.to_le_bytes());
        data.extend(w.hi.to_le_bytes());
    };
    let g=&p.0.wiring.gkr;
    word(g.top_lhs);
    word(g.top_rhs);
    let mut cursor=0;
    for layer in &g.layers {
        cursor+=1;
        for &(one,inf) in &layer.rounds{
            word(one);
            word(inf);
            word(native[cursor]);
            cursor+=2;
        }
        for w in [layer.vl0,layer.vl1,layer.vr0,layer.vr1]{word(w);}
        cursor+=3;
    }
    assert_eq!(cursor,native.len());
    word(g.f_eval);
    word(g.g_eval);
    for &w in p.0.wiring.gather.iter().chain(&s.public){word(w);}
    data.extend(flock_core::union::publics_digest(&s.public));
    assert_eq!(data.len(),8192+521*16);
    let path=std::path::PathBuf::from(env::var_os("MATH_INPUTS").unwrap());
    fs::write(path.join(format!("{name}.math")),data).unwrap();
}
