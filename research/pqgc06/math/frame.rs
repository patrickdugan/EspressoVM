mod boolean;
mod decode;
mod trace;

// Fixed-int little endian, one commitment followed by one complete proof.
// Two independent budgets (bytes and vector elements), no wire size hints.
const LIMIT: usize = 336 * 1024;
fn encode(p:&Proof)->Option<Vec<u8>> {
    let pair=(&p.1,&p.0);
    let len=bincode::serialized_size(&pair).ok()?;
    if len>LIMIT as u64 {return None}
    let mut frame=b"FM06".to_vec();
    frame.extend((len as u32).to_le_bytes());
    bincode::serialize_into(&mut frame,&pair).ok()?;
    Some(frame)
}
fn parse(e:&[u8])->Option<Proof>{
    if !e.starts_with(b"FM06") || e.len()>LIMIT+8 ||
        u32::from_le_bytes(e.get(4..8)?.try_into().ok()?) as usize!=e.len()-8 ||
        u64::from_le_bytes(e.get(8..16)?.try_into().ok()?) != 128 {return None}
    let (cm,p):(Commitment,R1csProofCircuitMerged)=decode::decode(&e[8..])?;
    let b=p.boolean.as_ref()?;
    if p.element.is_some() || p.wiring.bus.is_some() || p.wiring.gather.len()!=19 ||
       b.zerocheck.round1_ab.len()!=64 || b.zerocheck.round1_c.len()!=64 ||
       b.zerocheck.multilinear_rounds.len()!=16 || b.lincheck.rounds.len()!=9 ||
       b.lincheck.z_partial.len()!=64 {return None}
    let g=&p.wiring.gkr;
    let open=&p.pcs_open;
    if g.layers.len()!=12 || g.grinding_nonces.len()!=91 ||
       g.layers.iter().enumerate().any(|(i,l)|l.rounds.len()!=i) ||
       open.ring_switches.len()!=2 || open.ring_switches.iter().any(|r|r.s_hat_v.len()!=128) ||
       open.merged_rounds.len()!=15 || b.lincheck.matrix_evals.len()!=1 ||
       !matches!(&open.inner,flock_core::pcs::MergedInnerOpen::Split(_)){return None}
    let mp=&open.frobenius;
    if mp.values.len()!=2 || mp.values.iter().any(|v|v.len()!=128) ||
       mp.group_values.len()!=1 || mp.rounds.len()!=15 || mp.anchor.rounds.len()!=32 {
        return None
    }
    Some((p,cm))
}
fn roundtrip(name:&str,p:&Proof)->Proof {
    let baseline=include_str!("baseline.txt").lines().find(|l|l.starts_with(&format!("case {name} "))).unwrap();
    assert_eq!(hex(&Sha256::digest(bincode::serialize(p).unwrap())),
        baseline.split_whitespace().nth(6).unwrap(),"PQGC05 proof {name}");
    let frame=encode(p).unwrap();
    let q=parse(&frame).unwrap();
    assert!(encode(&q).unwrap()==frame);
    println!("frame {name} bytes={} sha256={}",frame.len(),hex(&Sha256::digest(&frame)));
    if name=="valid0" {
        assert_eq!(size(&p.1),4145);
        let flag=8+4145;
        assert_eq!(frame[flag],1);
        assert!(parse(&frame[..7]).is_none());
        assert!(parse(&frame[..frame.len()-1]).is_none());
        assert!(parse(&[&frame[..],&[0]].concat()).is_none());
        for (i,n) in [(0,4),(4,4),(8,8),(flag,1),(flag+1,8),(flag+9+64*16,8)]{
            let mut bad=frame.clone();
            bad[i..i+n].fill(255);
            assert!(parse(&bad).is_none());
        }
        let mut extra=frame.clone();
        extra.push(0);
        let n=extra.len()-8;
        extra[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        assert!(parse(&extra).is_none());
        assert!(parse(&vec![0;LIMIT+9]).is_none());
        let mut short=p.clone();
        short.0.wiring.gkr.layers[5].rounds.pop();
        assert!(parse(&encode(&short).unwrap()).is_none());
        let mut short=p.clone();
        short.0.pcs_open.ring_switches[0].s_hat_v.pop();
        assert!(parse(&encode(&short).unwrap()).is_none());
        let mut short=p.clone();
        short.0.pcs_open.frobenius.values[1].pop();
        assert!(parse(&encode(&short).unwrap()).is_none());
        let mut short=p.clone();
        short.0.pcs_open.frobenius.anchor.rounds.pop();
        assert!(parse(&encode(&short).unwrap()).is_none());
        println!("parser negatives=15");
    }
    q
}
