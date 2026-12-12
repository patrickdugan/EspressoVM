mod boolean;
mod decode;
mod trace;
use std::io::{Read,Write};

// Private pipe: trusted record length, record, then a peer envelope up to EOF.
// Only the verifier adapter creates the first two fields.
const MAX_BODY: usize = 336*1024;
fn main(){
    let mode=env::args().nth(1).unwrap();
    let mut input=std::io::stdin().lock();
    let mut length=[0;4];
    input.read_exact(&mut length).unwrap();
    let n=u32::from_le_bytes(length) as usize;
    assert!(n<=8192);
    let mut raw=vec![0;n];
    input.read_exact(&mut raw).unwrap();
    let Some(s)=Instance::parse(&raw) else {println!("record");return};
    if mode=="prove" {
        assert_eq!(input.read(&mut [0]).unwrap(),0);
        let (p,c)=Engine::new().prove(&s);
        eprintln!("PQGC06 geometry rows={} lanes={} cap={} proof={} commitment={}",
            s.rows.len(),c.params.num_lanes.unwrap(),c.cap.len(),
            bincode::serialized_size(&p).unwrap(),bincode::serialized_size(&c).unwrap());
        let body=bincode::serialize(&(c,p)).unwrap();
        assert!(body.len()<=MAX_BODY);
        let mut output=std::io::stdout().lock();
        output.write_all(b"PG06").unwrap();
        output.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        output.write_all(&body).unwrap();
        return;
    }
    assert!(mode=="verify" || mode=="trace");
    let mut envelope=Vec::new();
    input.take((MAX_BODY+9) as u64).read_to_end(&mut envelope).unwrap();
    let Some(proof)=parse(&envelope) else {println!("parser");return};
    let engine=Engine::new();
    let u=UnionInstance::new(&engine.registry,vec![s.rows.len()]);
    let Some(b) = proof.0.boolean.as_ref() else {println!("parser");return};
    let z = &b.zerocheck;
    let l = &b.lincheck;
    // Fixed single Boolean slot, nu=7, k_log=15 and a 6-bit RS skip.
    // The wiring tree can grow with the public record.
    if bincode::serialize(&proof.1.params).unwrap()!=bincode::serialize(&params(&u)).unwrap()
        || z.round1_ab.len()!=64 || z.round1_c.len()!=64 || z.multilinear_rounds.len()!=16
        || l.rounds.len()!=9 || l.z_partial.len()!=64
        || proof.0.element.is_some() || proof.0.wiring.bus.is_some()
        || proof.1.cap.len() != 1usize << params(&u).level_zero_cap_depth()
        || proof.0.wiring.gather.len()!=19 {
        println!("parser");return;
    }
    let checked=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||engine.verify(&s,&proof,DOMAIN)));
    match checked {
        Ok(Ok(()))=>{
            if mode=="trace" {trace::record(&engine,&s,&proof)}
            println!("accept");
        },
        Ok(Err(_))=>println!("crypto"),
        Err(_)=>println!("fault"),
    }
}
fn parse(e:&[u8])->Option<Proof>{
    if !e.starts_with(b"PG06") || e.len()>MAX_BODY+8 ||
        u32::from_le_bytes(e.get(4..8)?.try_into().ok()?) as usize!=e.len()-8 ||
        u64::from_le_bytes(e.get(8..16)?.try_into().ok()?) != 128 {return None}
    let (cm,p):(Commitment,R1csProofCircuitMerged)=decode::decode(&e[8..])?;
    Some((p,cm))
}
