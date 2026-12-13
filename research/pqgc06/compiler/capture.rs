//! Accepted native transcript exporter. Only used with synthetic verifier-owned
//! records and decoded FM06 proofs in disposable directories. No tape is committed.
use super::*;
use std::io::{BufWriter,Write};
use flock_transcript::challenger::Challenger;
use crate::local_record::{RecordingChallenger,TranscriptOp as Op};

fn scalar(w:F128)->String {
    let mut b=[0u8;16];
    b[..8].copy_from_slice(&w.lo.to_le_bytes());
    b[8..].copy_from_slice(&w.hi.to_le_bytes());
    hex(&b)
}
fn count(ops:&[Op])->usize {
    ops.iter().map(|op| match op {
        Op::Forked{ops,..}=>2+count(ops),
        _=>1,
    }).sum()
}
fn write_ops(out:&mut impl Write,ops:&[Op])->std::io::Result<()> {
    for op in ops {
        match op {
            Op::Label(x)=>writeln!(out,"LABEL {}",hex(x))?,
            Op::ObserveScalar=>writeln!(out,"A")?,
            Op::ObserveSlice(n)=>writeln!(out,"AS {n}")?,
            Op::ObserveBytes(n)=>writeln!(out,"BYTES {n}")?,
            Op::SqueezeScalar=>writeln!(out,"S")?,
            Op::SqueezeSlice(n)=>writeln!(out,"SS {n}")?,
            Op::LegacyPow{bits}=>writeln!(out,"POW {bits}")?,
            Op::Forked{label,ops}=>{
                writeln!(out,"F {}",hex(label))?;
                write_ops(out,ops)?;
                writeln!(out,"E")?;
            }
            Op::Merge{fork}=>writeln!(out,"J {fork}")?,
            Op::Pow{..}=>panic!("unexpected duplex profile"),
        }
    }
    Ok(())
}
pub(super) fn run(args:&[String]){
    assert_eq!(args.len(),5);
    assert!(fs::metadata(&args[2]).unwrap().len()<=8192);
    assert!(fs::metadata(&args[3]).unwrap().len()<=(FM06_LIMIT+8) as u64);
    let record=fs::read(&args[2]).unwrap();
    let frame=fs::read(&args[3]).unwrap();
    let s=Instance::parse(&record).expect("authoritative record");
    let p=parse_fm06(&frame).expect("strict frame");
    assert_eq!(encode_fm06(&p).unwrap(),frame);
    let e=Engine::new();
    e.verify(&s,&p,DOMAIN).expect("ordinary verifier must accept");
    let u=UnionInstance::new(&e.registry,vec![s.rows.len()]);
    let c=s.circuit(&e.registry);
    let cd=hex(&c.digest());
    let rows=s.rows.len();
    assert!(matches!((rows,cd.as_str()),
        (29,"8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1")|
        (30,"f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4")));
    let new=||RecordingChallenger::new(FsChallenger::new(DOMAIN));
    let mut prefix=new();
    u.bind_statement_circuit(&mut prefix,&p.1,&c.digest(),&s.public);
    let mut tape=new();
    verify_ligerito_union_circuit(&u,&c,&s.public,&[e.block.csc_lincheck_circuit()],&p.1,&p.0,&params(&u),&mut tape).expect("recorded verifier must accept");
    let shape=tape.shape();
    assert!(shape.ops().starts_with(prefix.shape().ops()));
    assert!(matches!(prefix.shape().ops(),[Op::Label(a),Op::ObserveBytes(32),Op::ObserveBytes(8),Op::ObserveBytes(4096),Op::Label(b),Op::ObserveBytes(32),Op::ObserveBytes(32)]
        if a==b"flock-mixed-v1" && b==b"flock-circuit-stmt-v2"));
    let live=(0..c.sigma().len()).filter(|&i|c.live_mask().is_live(i)).count();
    let sd=shape.digest_hex();
    if rows==29{
        assert_eq!(sd,"76956ace9251b97e72607ac48551cb3af72f3292597a367086c1f9da7855fbb9");
    }
    let public=flock_core::union::publics_digest(&s.public);
    // Provenance: expected values are independently read from the recorder,
    // but literal/cap/nonce inputs come from the decoded proof and record.
    let inputs=vec![u.registry().digest().to_vec(),(rows as u64).to_le_bytes().to_vec(),
        p.1.cap.as_flattened().to_vec(),c.digest().to_vec(),public.to_vec()];
    assert_eq!(prefix.payloads(),inputs.as_slice());
    // This lowering is pinned to the historical structure. A changed 30-row
    // geometry stops here with the exact profile, rather than substituting the 29-row tape.
    eprintln!("C3_PROFILE rows={rows} public={} live={live} shape={sd} circuit={cd} native_values={} native_payloads={} native_challenges={}",
        s.public.len(),tape.values().len(),tape.payloads().len(),tape.challenges().len());
    let (symbols,data)=crate::binding::lower(&c,&p,inputs,true);
    assert_eq!(data,tape.payloads());
    assert_eq!(symbols.len(),tape.values().len());
    for (symbol,w) in symbols.iter().zip(tape.values()){
        assert_eq!(symbol.resolve(tape.challenges()),w.lo as u128|((w.hi as u128)<<64));
    }
    let mut pubbytes=Vec::with_capacity(s.public.len()*16);
    for w in &s.public{
        pubbytes.extend(w.lo.to_le_bytes());
        pubbytes.extend(w.hi.to_le_bytes());
    }
    let mut o=BufWriter::new(fs::File::create(&args[4]).unwrap());
    writeln!(o,"PQGC06C3 1").unwrap();
    writeln!(o,"PROFILE {rows} {} {cd} {sd} {live}",s.public.len()).unwrap();
    writeln!(o,"DOMAIN {}",hex(DOMAIN)).unwrap();
    writeln!(o,"PUBLIC {}",hex(&pubbytes)).unwrap();
    writeln!(o,"PAYLOADS {}",data.len()).unwrap();
    for b in &data{writeln!(o,"P {}",hex(b)).unwrap();}
    writeln!(o,"SYMBOLS {}",symbols.len()).unwrap();
    for x in symbols{
        use crate::binding::Input::*;
        match x{
            Literal(w)=>writeln!(o,"L {}",scalar(w)),
            Back(i)=>writeln!(o,"B {i}"),
            Scaled(i,w)=>writeln!(o,"M {i} {}",scalar(w)),
        }.unwrap();
    }
    writeln!(o,"OBSERVED {}",tape.values().len()).unwrap();
    for &w in tape.values(){writeln!(o,"O {}",scalar(w)).unwrap();}
    writeln!(o,"CHALLENGES {}",tape.challenges().len()).unwrap();
    for &w in tape.challenges(){writeln!(o,"C {}",scalar(w)).unwrap();}
    writeln!(o,"OPS {}",count(shape.ops())).unwrap();
    write_ops(&mut o,shape.ops()).unwrap();
    o.flush().unwrap();
    assert!(fs::metadata(&args[4]).unwrap().len()<=4*1024*1024);
    eprintln!("C3_CAPTURE_OK rows={rows} shape={sd}");
}
