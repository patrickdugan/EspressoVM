'use strict';
// Native accepted-tape differential, not a full verifier. Expected observations
// and squeezes are only a diagnostic oracle, never used to build input wires.
const {Gates,Transcript,publicDigest}=require('./wire_fs.js');
const {mul}=require('./wire_field.js');
const MAX_BYTES=4*1024*1024, MAX_WORDS=4096, MAX_OPS=4096;
const HIST='8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1';
const SHZ='f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4';
const SHAPE='76956ace9251b97e72607ac48551cb3af72f3292597a367086c1f9da7855fbb9';
function ok(x,msg='invariant'){if(!x)throw Error(msg);}
function unhex(x){ok(typeof x==='string'&&x.length%2===0&&/^[0-9a-f]*$/.test(x),'hex encoding');return Array.from({length:x.length/2},(_,i)=>parseInt(x.slice(2*i,2*i+2),16));}
const hex=x=>x.map(v=>v.toString(16).padStart(2,'0')).join('');
const reveal=w=>hex(w.map(b=>b.reduce((z,x,i)=>z+((x%2)<<i),0)));
const number=x=>{ok(/^(0|[1-9][0-9]*)$/.test(x),'integer');const n=Number(x);ok(Number.isSafeInteger(n)&&n<=0xffffffff,'integer bound');return n;};
const little=x=>x.reduceRight((z,v)=>(z<<8n)|BigInt(v),0n);
const ascii=x=>{const b=unhex(x);ok(b.length>0&&b.length<=128&&b.every(x=>x<128),'domain');return String.fromCharCode(...b);};
const sameWires=(a,b)=>a.length===b.length&&a.every((x,i)=>x.length===b[i].length&&x.every((w,j)=>w===b[i][j]));
function parse(s,synthetic=false){
 ok(typeof s==='string'&&s.length<=MAX_BYTES&&s.endsWith('\n'),'tape bound/framing');
 const l=s.trimEnd().split('\n').map(x=>x.split(' ')),take=t=>{const a=l.shift();ok(a&&a[0]===t,'expected '+t);return a.slice(1);};
 const [v]=take('PQGC06C3');ok(v==='1');
 const [rows,words,circuit,shape,live]=take('PROFILE');
 const d={rows:number(rows),words:number(words),circuit,shape,live:number(live)};
 ok(d.words>0&&d.words<=MAX_WORDS&&d.live>2&&unhex(circuit).length===32&&unhex(shape).length===32);
 if(!synthetic){
  ok((d.rows===29&&d.circuit===HIST&&d.shape===SHAPE)||(d.rows===30&&d.circuit===SHZ),'profile identity');
 }
 d.domain=ascii(take('DOMAIN')[0]);d.public=unhex(take('PUBLIC')[0]);ok(d.public.length===16*d.words,'public vector width');
 const section=(name,read)=>{const [size]=take(name),n=number(size);ok(n<=MAX_WORDS,'section size');return Array.from({length:n},()=>read());};
 d.payloads=section('PAYLOADS',()=>unhex(take('P')[0]));
 d.symbols=section('SYMBOLS',()=>{
  const a=l.shift();ok(a&&['L','B','M'].includes(a[0]),'symbol type');
  if(a[0]==='L'){ok(a.length===2&&unhex(a[1]).length===16);return {kind:'L',hex:a[1]};}
  if(a[0]==='B'){ok(a.length===2);return {kind:'B',index:number(a[1])};}
  ok(a.length===3&&unhex(a[2]).length===16);return {kind:'M',index:number(a[1]),hex:a[2]};
 });
 d.observed=section('OBSERVED',()=>{const [x]=take('O');ok(unhex(x).length===16);return x;});
 d.challenges=section('CHALLENGES',()=>{const [x]=take('C');ok(unhex(x).length===16);return x;});
 const [opCount]=take('OPS');const count=number(opCount);ok(count<=MAX_OPS);
 d.ops=[];for(let i=0;i<count;i++){const x=l.shift();ok(x&&['LABEL','BYTES','A','AS','S','SS','POW','F','E','J'].includes(x[0]),'operation');d.ops.push(x);}
 ok(l.length===0,'trailing tape lines');
 ok(d.observed.length===d.symbols.length,'observation count');
 if(!synthetic&&d.rows===29)ok(d.symbols.length===1201&&d.payloads.length===209&&d.challenges.length===772,'historical tape counts');
 return d;
}
function replay(d,opts={}){
 const g=new Gates(),pub=publicDigest(g,g.bytes(d.public,true));
 // Prefix registry digest, active row count, commitment cap, circuit digest,
 // independently reconstructed Flock public digest. Later payloads are proof
 // cap bytes/nonces, with exact targets supplied from the public live count.
 ok(d.payloads.length>=5&&d.payloads[0].length===32&&d.payloads[1].length===8&&d.payloads[2].length===4096&&d.payloads[3].length===32&&d.payloads[4].length===32,'v2 prefix payload shapes');
 ok(little(d.payloads[1])===BigInt(d.rows)&&hex(d.payloads[3])===d.circuit,'prefix profile binding');
 const stat={squeezes:0,nonce_checks:0,zero_nonce_checks:0,exact_targets:0,leading_bit_checks:0,forks:0,joins:0,seed_join_words:0,scaled_words:0,backrefs:0,literal_words:0,observation_matches:0,challenge_matches:0,nonce_passes:0};
 const flat=[],observations=[];let p=0,s=0,i=0,accept=1,first=null;
 const compare=(kind,index,got,want)=>{if(got===want)return true;if(first===null)first={kind,index};return false;};
 const pd=compare('public_digest',4,reveal(pub),hex(d.payloads[4]));
 function scalar(){
  const q=d.symbols[s];ok(q,'missing scalar');let w;
  if(q.kind==='L'){w=g.bytes(unhex(q.hex),true);stat.literal_words++;}
  else{
   ok(q.index<flat.length,'forward reference');w=flat[q.index];stat.backrefs++;
   if(q.kind==='M'){
    // In the pinned binding this scaled slot follows the literal q_eval.
    const prev=d.symbols[s-1];ok(prev&&prev.kind==='L'&&prev.hex===q.hex,'scale provenance');
    const b=observations[s-1];ok(b&&b.length===16);
    const r=mul(g,w.flat(),b.flat(),'eval31',6);w=Array.from({length:16},(_,i)=>r.slice(8*i,8*i+8));stat.scaled_words++;
   }
  }
  if(compare('observe',s,reveal(w),d.observed[s]))stat.observation_matches++;
  observations.push(w);s++;return w;
 }
 function payload(){const x=d.payloads[p];ok(x!==undefined,'missing payload');return [p++,x];}
 function stream(domain,seed=[],depth=0){
  ok(depth<=8,'fork depth');const t=new Transcript(g,domain),children=[];let pending=seed.slice(),last=[];
  while(i<d.ops.length){
   const [op,arg,...extra]=d.ops[i++];ok(extra.length===0,'op arity');
   if(op==='E'){ok(depth>0&&!arg&&pending.length===0&&children.every(x=>x.merged)&&last.length===2,'child close');return {last,accept:t.verdict(),merged:false};}
   if(op==='LABEL'){ok(!pending.length);t.label(ascii(arg));last=[];}
   else if(op==='BYTES'){
    ok(!pending.length);const [idx,x]=payload();ok(x.length===number(arg),'payload width');
    const w=idx===4?pub:g.bytes(x,idx!==0&&idx!==1&&idx!==3);t.observeBytes(w);last=[];
   }else if(op==='A'||op==='AS'){
    const count=op==='A'?1:number(arg);ok(count>0&&count<=MAX_WORDS);
    const w=Array.from({length:count},scalar);
    if(pending.length){ok(op==='A'&&sameWires(w,[pending.shift()]),'seed/join must use identical derived wires');stat.seed_join_words++;}
    t.observe(w,op==='AS');last=[];
   }else if(op==='S'||op==='SS'){
    ok(!pending.length);const count=op==='S'?1:number(arg);
    const w=t.squeeze(count,op==='SS');stat.squeezes++;
    for(const x of w){const j=flat.length;ok(j<d.challenges.length,'extra challenge');if(compare('challenge',j,reveal(x),d.challenges[j]))stat.challenge_matches++;flat.push(x);}
    last=op==='S'?last.concat(w).slice(-2):[];
   }else if(op==='POW'){
    ok(!pending.length);const bits=number(arg),[idx,b]=payload();let policy;
    if(bits===0xffffffff){
     ok(b.length===16,'exact target payload');const target=((1n<<64n)-1n)/BigInt(d.live-1);
     ok(little(b.slice(8))===target,'target must be derived from public live count');policy={target};stat.exact_targets++;
    }else{ok(b.length===8&&bits<=64,'nonce width');policy={bits};if(bits===0)stat.zero_nonce_checks++;else stat.leading_bit_checks++;}
    const n=b.slice(0,8);if(opts.corruptNonce===idx)n[0]^=1;
    const pass=t.pow(g.bytes(n,true),policy);stat.nonce_checks++;
    if(pass%2)stat.nonce_passes++;else if(first===null)first={kind:'nonce',index:idx};
    last=[];
   }else if(op==='F'){
    ok(!pending.length&&last.length===2,'fork seed convention');
    children.push(stream(ascii(arg),last,depth+1));stat.forks++;last=[];
   }else if(op==='J'){
    ok(!pending.length,'overlapping merge');const child=children[number(arg)];ok(child&&!child.merged,'invalid merge');
    child.merged=true;pending=child.last.slice();accept=g.and(accept,child.accept);stat.joins++;last=[];
   }else throw Error('unhandled op '+op);
  }
  ok(depth===0&&!pending.length&&children.every(x=>x.merged),'unclosed transcript');
  return {accept:t.verdict(),last};
 }
 const end=stream(d.domain);
 accept=g.and(accept,end.accept);
 ok(p===d.payloads.length&&s===d.symbols.length&&flat.length===d.challenges.length,'tape not exhausted');
 const r={...stat,profile_rows:d.rows,public_words:d.words,circuit_digest:d.circuit,shape_digest:d.shape,
  public_digest_match:pd,all_native_values_match:first===null,first_mismatch:first,transcript_accept_bit:accept%2,...g.stats(),
  complete_flock_verifier:false,garbled_execution:false,physical_ciphertext_bytes:null,security_qualification:'UNVERIFIED',release_qualified:false,custody_authorized:false,public_broadcast_allowed:false};
 return r;
}
function synthetic(){
 // Two branches with a delayed join, dynamic scaled slot, and a zero-bit nonce.
 // Oracle is generated by the C1 clear backend; hosted native tests are separate.
 const g=new Gates(),t=new Transcript(g,'c3-synthetic'),reg=Array(32).fill(7),rows=29,cb=Array(32).fill(9),cap=Array(4096).fill(11),pub=Array.from({length:16},(_,i)=>i);
 const words=[],symbols=[],observed=[],payloads=[],ops=[];
 const emit=(...x)=>ops.push(x);
 const payload=(t,b)=>{payloads.push(b);emit('BYTES',String(b.length));t.observeBytes(g.bytes(b));};
 const sq=t=>{const w=t.squeeze()[0];emit('S');words.push(w);return words.length-1;};
 const back=(t,i)=>{symbols.push(['B',String(i)]);observed.push(reveal(words[i]));emit('A');t.observe([words[i]]);};
 const literal=(t,b)=>{symbols.push(['L',hex(b)]);observed.push(hex(b));emit('A');t.observe([g.bytes(b)]);};
 payload(t,reg);payload(t,[rows,0,0,0,0,0,0,0]);payload(t,cap);payload(t,cb);
 payload(t,unhex(reveal(publicDigest(g,g.bytes(pub)))));
 const i0=sq(t),i1=sq(t),c=new Transcript(g,'child');emit('F',hex([99,104,105,108,100]));back(c,i0);back(c,i1);
 const nonce=Array(8).fill(0);payloads.push(nonce);emit('POW','0');c.pow(g.bytes(nonce),{bits:0});
 const c0=sq(c),c1=sq(c);emit('E');
 const q=Array(16).fill(3);literal(t,q);
 symbols.push(['M',String(i0),hex(q)]);
 const product=mul(g,words[i0].flat(),g.bytes(q).flat(),'eval31',6),scaled=Array.from({length:16},(_,i)=>product.slice(8*i,8*i+8));
 observed.push(reveal(scaled));emit('A');t.observe([scaled]);sq(t);
 emit('J','0');back(t,c0);back(t,c1);sq(t);
 const lines=['PQGC06C3 1','PROFILE 29 1 '+hex(cb)+' '+hex(Array(32).fill(0))+' 4','DOMAIN '+hex(Array.from('c3-synthetic',x=>x.charCodeAt(0))),'PUBLIC '+hex(pub),
 'PAYLOADS '+payloads.length,...payloads.map(p=>'P '+hex(p)),'SYMBOLS '+symbols.length,...symbols.map(x=>x.join(' ')),
 'OBSERVED '+observed.length,...observed.map(x=>'O '+x),'CHALLENGES '+words.length,...words.map(x=>'C '+reveal(x)),'OPS '+ops.length,...ops.map(x=>x.join(' '))];
 const d=parse(lines.join('\n')+'\n',true),r=replay(d);
 ok(r.all_native_values_match&&r.transcript_accept_bit===1&&r.seed_join_words===4&&r.scaled_words===1);
 const m=replay(d,{corruptNonce:5});ok(m.transcript_accept_bit===0&&!m.all_native_values_match,'corrupted nonce');
 const o={...d,challenges:d.challenges.slice()};o.challenges[0]='00'.repeat(16);const z=replay(o);
 ok(z.transcript_accept_bit===1&&!z.all_native_values_match,'oracle isolation');
 const stable=(a,b)=>['inputs','ands','xors','compressions','shape32'].every(k=>a[k]===b[k]);
 ok(stable(r,m)&&stable(r,z),'topology changed');
 return {status:'SYNTHETIC_REPLAY_PASS',matched_challenges:r.challenge_matches,matched_observations:r.observation_matches,seed_join_words:r.seed_join_words,scaled_words:r.scaled_words,nonce_mutation_rejected:true,oracle_mutation_does_not_drive_wires:true,topology_equal:true,stats:{inputs:r.inputs,ands:r.ands,xors:r.xors,compressions:r.compressions,shape32:r.shape32},native_tape_executed:false,physical_ciphertext_bytes:null};
}
module.exports={parse,replay,synthetic};
if(require.main===module){
 if(process.argv[2]==='--selftest')console.log(JSON.stringify(synthetic(),null,2));
 else{
  const fs=require('fs'),p=process.argv[2];ok(p&&fs.statSync(p).size<=MAX_BYTES,'file bound');
  const d=parse(fs.readFileSync(p,'utf8')),r=replay(d);
  ok(r.all_native_values_match&&r.transcript_accept_bit===1,'native differential '+JSON.stringify(r.first_mismatch));
  // Test a deterministic zero-bit nonce if present; otherwise flip first nonce.
  let cursor=0,first=-1,zero=-1;
  for(const [op,a] of d.ops){if(op==='BYTES')cursor++;else if(op==='POW'){if(first<0)first=cursor;if(a==='0'&&zero<0)zero=cursor;cursor++;}}
  ok(first>=0);
  const x=replay(d,{corruptNonce:zero>=0?zero:first});
  ok(x.transcript_accept_bit===0&&!x.all_native_values_match,'nonce mutation did not reject');
  ok(['inputs','ands','xors','compressions','shape32'].every(k=>r[k]===x[k]),'mutation topology changed');
  console.log(JSON.stringify({...r,nonce_mutation_rejected:true,mutation_topology_equal:true},null,2));
 }
}
