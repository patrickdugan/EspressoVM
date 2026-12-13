//! Local-only F128 gate-list differential against pinned native flock-field.
//! Runs a separate producer and evaluator; raw labels remain in disposable files.
//! This is component evidence, with trusted locally compiled topology and public inputs.
use garbled_snark_verifier::{
    AesCcrGateHasher, CircuitContext, EvaluatedWire, GarbleMode, GarbledWire, Gate, GateHasher, S, WireId,
    circuit::{CiphertextHandler,CiphertextSource,CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,EvaluateMode,StreamingResult,FALSE_WIRE,TRUE_WIRE},
};
use flock_field::F128;
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{fs,io::{Read,Write},path::Path,time::Instant};

const CAP:usize=65_536;
const MAX_GRAPH:usize=100_000;
const MAX_FILE:u64=4*1024*1024;
const DOMAIN:&[u8]=b"espressovm/pqgc06c2/field-label/v1";
#[derive(Deserialize)]
struct Stats { inputs:usize, xors:usize, ands:usize }
#[derive(Deserialize)]
struct Fixture {schema:String,inputs:usize,graph:Vec<[usize;4]>,outputs:Vec<usize>,choices:Vec<u8>,expected:String,stats:Stats}
impl Fixture {
    fn read(path:&Path)->Self {
        let f=fs::File::open(path).unwrap();
        assert!(f.metadata().unwrap().len()<=MAX_FILE);
        let mut raw=Vec::new();
        f.take(MAX_FILE+1).read_to_end(&mut raw).unwrap();
        assert!(raw.len() as u64<=MAX_FILE);
        let s:Self=serde_json::from_slice(&raw).unwrap();
        assert_eq!(s.schema,"pqgc06-f128-graph/v1");
        assert_eq!(s.inputs,256);
        assert_eq!(s.outputs.len(),128);
        assert_eq!(s.choices.len(),s.inputs);
        assert!(s.choices.iter().all(|&b|b<2));
        assert!(s.graph.len()>=s.inputs&&s.graph.len()<=MAX_GRAPH);
        let mut counts=[0;3];
        for (i,&[op,id,a,b]) in s.graph.iter().enumerate(){
            assert_eq!(id,i+2);
            assert!(op<=2);
            counts[op]+=1;
            if i<s.inputs {assert_eq!([op,a,b],[0,0,0]);}
            else {assert!(op>=1&&a<id&&b<id);}
        }
        assert!(s.outputs.iter().all(|&i|i<s.graph.len()+2));
        assert_eq!(counts,[s.stats.inputs,s.stats.xors,s.stats.ands]);
        assert_eq!(s.native(),u128::from_str_radix(&s.expected,16).unwrap());
        s
    }
    fn native(&self)->u128 {
        let words:Vec<u128>=self.choices.chunks_exact(128).map(|b|b.iter().enumerate().fold(0,|v,(i,&x)|v|((x as u128)<<i))).collect();
        let f=|w:u128|F128::new(w as u64,(w>>64) as u64);
        let p=f(words[0])*f(words[1]);p.lo as u128|((p.hi as u128)<<64)
    }
    fn graph_digest(&self)->String {
        let mut h=Sha256::new();
        h.update(b"espressovm/pqgc06c2/field-graph/v1");
        for n in [self.inputs,self.graph.len(),self.outputs.len()] {h.update((n as u64).to_le_bytes());}
        for gate in &self.graph{for &n in gate{h.update((n as u64).to_le_bytes());}}
        for &n in &self.outputs{h.update((n as u64).to_le_bytes());}
        hex::encode(h.finalize())
    }
    fn circuit(&self,c:&mut impl CircuitContext,w:&[WireId])->Vec<WireId>{
        assert_eq!(w.len(),self.inputs);
        let mut ids=vec![FALSE_WIRE,TRUE_WIRE];ids.extend_from_slice(w);
        for &[op,id,a,b] in &self.graph[self.inputs..]{
            assert_eq!(id,ids.len());
            let out=c.issue_wire();
            c.add_gate(if op==1{Gate::xor(ids[a],ids[b],out)}else{Gate::and(ids[a],ids[b],out)});
            ids.push(out);
        }
        self.outputs.iter().map(|&i|ids[i]).collect()
    }
}
#[derive(Default)]
struct Tables(Vec<S>);
impl CiphertextHandler for Tables{
    type Result=Vec<S>;
    fn handle(&mut self,x:S){self.0.push(x);}
    fn finalize(self)->Vec<S>{self.0}
}
impl CiphertextSource for Tables{
    type Result=();
    fn recv(&mut self)->Option<S>{self.0.pop()}
    fn finalize(self){assert!(self.0.is_empty());}
}
type G=GarbleMode<AesCcrGateHasher,Tables>;
type E=EvaluateMode<AesCcrGateHasher,Tables>;
struct Inputs(usize,Vec<EvaluatedWire>);
impl CircuitInput for Inputs{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0).map(|_|issue()).collect()}
    fn collect_wire_ids(w:&Vec<WireId>)->Vec<WireId>{w.clone()}
}
impl EncodeInput<G> for Inputs{
    fn encode(&self,w:&Vec<WireId>,m:&mut G){for &id in w{let v=m.issue_garbled_wire();m.feed_wire(id,v);}}
}
impl EncodeInput<E> for Inputs{
    fn encode(&self,w:&Vec<WireId>,m:&mut E){assert_eq!(w.len(),self.1.len());for (&id,v) in w.iter().zip(&self.1){m.feed_wire(id,v.clone());}}
}
fn take<const N:usize>(r:&mut impl Read)->[u8;N]{let mut b=[0;N];r.read_exact(&mut b).unwrap();b}
fn hash(salt:u128,i:usize,bit:bool,label:S)->[u8;32]{
    Sha256::new().chain_update(DOMAIN).chain_update(salt.to_le_bytes())
        .chain_update((i as u64).to_le_bytes()).chain_update([bit as u8])
        .chain_update(label.to_u128().to_le_bytes()).finalize().into()
}
fn eof(r:&mut impl Read){assert_eq!(r.read(&mut [0u8;1]).unwrap(),0);}

#[derive(Deserialize)]
struct VectorFile {schema:String,cases:Vec<VectorCase>}
#[derive(Deserialize)]
struct VectorCase {op:String,a:Vec<String>,b:Vec<String>,result:Vec<String>}
fn native_vectors(path:&Path) {
    let file=fs::File::open(path).unwrap();assert!(file.metadata().unwrap().len()<=MAX_FILE);
    let mut raw=Vec::new();file.take(MAX_FILE+1).read_to_end(&mut raw).unwrap();assert!(raw.len() as u64<=MAX_FILE);
    let v:VectorFile=serde_json::from_slice(&raw).unwrap();assert_eq!(v.schema,"pqgc06c2-native-vectors/v1");assert_eq!(v.cases.len(),76);
    let parse=|s:&String|{let w=u128::from_str_radix(s,16).unwrap();F128::new(w as u64,(w>>64) as u64)};
    let pack=|v:F128|format!("{:016x}{:016x}",v.hi,v.lo);
    let mut counts=[0usize;4];
    for c in &v.cases{
        let a:Vec<_>=c.a.iter().map(parse).collect();let b:Vec<_>=c.b.iter().map(parse).collect();
        let result=match c.op.as_str(){
            "mul128"=>{assert_eq!((a.len(),b.len()),(1,1));counts[0]+=1;vec![pack(a[0]*b[0])]},
            "inv128"=>{assert_eq!((a.len(),b.len()),(1,0));counts[1]+=1;vec![pack(a[0].inv())]},
            "square128"=>{assert_eq!((a.len(),b.len()),(1,0));counts[2]+=1;vec![pack(a[0].square())]},
            "mul256"=>{assert_eq!((a.len(),b.len()),(2,2));counts[3]+=1;let p=flock_field::F256::new(a[0],a[1])*flock_field::F256::new(b[0],b[1]);vec![pack(p.c0),pack(p.c1)]},
            _=>panic!("unknown operation"),
        };
        assert_eq!(result,c.result);
    }
    assert_eq!(counts,[42,5,5,24]);
    println!("{}",serde_json::json!({"schema":"pqgc06c2-native-parity/v1","cases":v.cases.len(),"mul128":counts[0],"inv128":counts[1],"square128":counts[2],"mul256":counts[3],"all_match":true,"component_only":true,"security_qualification":"UNVERIFIED"}));
}

fn main(){
    let args:Vec<_>=std::env::args().collect();
    if args.len()==3&&args[1]=="native"{native_vectors(Path::new(&args[2]));return;}
    assert_eq!(args.len(),4);
    let fixture=Fixture::read(Path::new(&args[2]));
    let dir=Path::new(&args[3]);let digest=fixture.graph_digest();
    let start=Instant::now();let n=fixture.inputs;
    match args[1].as_str(){
        "produce"=>{
            fs::create_dir(dir).unwrap();
            let mode=G::new_with_seed(CAP,rand::random::<[u8;32]>(),Tables::default());
            let salt=mode.gate_hasher_seed().to_u128();
            let g:StreamingResult<G,_,Vec<GarbledWire>>=CircuitBuilder::run_streaming(Inputs(n,vec![]),mode,|c,w|fixture.circuit(c,w));
            let mut setup=fs::File::create(dir.join("setup")).unwrap();
            for x in [salt,g.true_wire_constant.select(true).to_u128(),g.false_wire_constant.select(false).to_u128()]{setup.write_all(&x.to_le_bytes()).unwrap();}
            for (i,w) in g.input_wire_values.iter().chain(&g.output_value).enumerate(){
                for b in [false,true]{setup.write_all(&hash(salt,i,b,w.select(b))).unwrap();}
            }
            setup.sync_all().unwrap();
            let mut selected=fs::File::create(dir.join("selected")).unwrap();
            for (&b,w) in fixture.choices.iter().zip(&g.input_wire_values){selected.write_all(&w.select(b!=0).to_u128().to_le_bytes()).unwrap();}
            selected.sync_all().unwrap();
            let mut ct=fs::File::create(dir.join("ct")).unwrap();
            let count=g.ciphertext_handler_result.len();
            for b in g.ciphertext_handler_result{ct.write_all(&b.to_u128().to_le_bytes()).unwrap();}
            ct.sync_all().unwrap();
            assert_eq!(ct.metadata().unwrap().len(),16*count as u64);
            assert!(count<=fixture.stats.ands);
            assert_eq!(g.gate_count.nonfree_gate_count() as usize,fixture.stats.ands);
            println!("{}",serde_json::json!({"action":"produce","graph_sha256":digest,"logical_ands":fixture.stats.ands,"physical_blocks":count,"ciphertext_bytes":16*count,"setup_bytes":setup.metadata().unwrap().len(),"selected_bytes":selected.metadata().unwrap().len(),"elapsed_us":start.elapsed().as_micros()}));
        }
        "evaluate"=>{
            let mut setup=fs::File::open(dir.join("setup")).unwrap();
            let [salt,t,f]=std::array::from_fn(|_|u128::from_le_bytes(take(&mut setup)));
            let pairs:Vec<[[u8;32];2]>=(0..n+128).map(|_|[take(&mut setup),take(&mut setup)]).collect();eof(&mut setup);
            let mut sel=fs::File::open(dir.join("selected")).unwrap();
            let active=fixture.choices.iter().enumerate().map(|(i,&b)|{
                let label=S::from_u128(u128::from_le_bytes(take(&mut sel)));assert_eq!(pairs[i][b as usize],hash(salt,i,b!=0,label));EvaluatedWire::new(label,b!=0)
            }).collect();eof(&mut sel);
            let mut ct=fs::File::open(dir.join("ct")).unwrap();
            let len=ct.metadata().unwrap().len() as usize;
            assert!(len%16==0&&len/16<=fixture.stats.ands);
            let mut tables:Vec<_>=(0..len/16).map(|_|S::from_u128(u128::from_le_bytes(take(&mut ct)))).collect();eof(&mut ct);tables.reverse();
            let e:StreamingResult<E,_,Vec<EvaluatedWire>>=CircuitBuilder::streaming_evaluation(Inputs(n,active),CAP,t,f,AesCcrGateHasher::new(S::from_u128(salt)),Tables(tables),|c,w|fixture.circuit(c,w));
            let mut answer=0u128;
            for (i,w) in e.output_value.iter().enumerate(){
                let [z,o]=[false,true].map(|b|hash(salt,n+i,b,w.active_label)==pairs[n+i][b as usize]);assert!(z^o);answer|=(o as u128)<<i;
            }
            assert_eq!(answer,fixture.native());
            assert_eq!(e.gate_count.nonfree_gate_count() as usize,fixture.stats.ands);
            println!("{}",serde_json::json!({"action":"evaluate","graph_sha256":digest,"native_match":true,"logical_ands":fixture.stats.ands,"ciphertext_bytes":len,"elapsed_us":start.elapsed().as_micros()}));
        }
        _=>panic!("expected produce/evaluate")
    }
}
