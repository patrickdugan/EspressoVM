'use strict';
// Flock GHASH basis, polynomial t^128+t^7+t^2+t+1. F256 = F128[u]/(u²+u+t^-1).
// Public linear maps use exact GF(2) arithmetic; all dynamic operations use wires.
const {Gates}=require('./wire_fs.js');
const MASK=(1n<<128n)-1n, NR=(1n<<127n)|0x43n;
function ok(x,m='invariant'){if(!x)throw Error(m);}
function r128(a,b){let z=0n;for(let i=0;i<128;i++){if(b&1n)z^=a;b>>=1n;const h=a>>127n;a=((a<<1n)&MASK)^(h?0x87n:0n);}return z;}
function pow(a,n){let z=1n;while(n){if(n&1n)z=r128(z,a);a=r128(a,a);n>>=1n;}return z;}
function r8(a,b){let z=0;for(let i=0;i<8;i++){if(b&1)z^=a;b>>=1;a=((a<<1)&255)^((a&128)?27:0);}return z;}
function p8(a,n){let z=1;while(n){if(n&1)z=r8(z,a);a=r8(a,a);n>>=1;}return z;}
function eval8(a,x){let z=0;for(let i=a.length-1;i>=0;i--)z=r8(z,x)^a[i];return z;}
function bytes128(a){return Array.from({length:16},(_,i)=>Number(a>>BigInt(8*i)&255n));}
function dynamic(g,a){return g.bytes(bytes128(a),true).flat();}
function reveal(a){return a.reduce((z,w,i)=>z^(BigInt(w%2)<<BigInt(i)),0n);}
function hx(x){return x.toString(16).padStart(32,'0');}
function xor(g,a,b){ok(a.length===b.length);return a.map((x,i)=>g.xor(x,b[i]));}
function rowsFromCols(cols,n){const rows=Array(n).fill(0n);for(let j=0;j<cols.length;j++)for(let i=0;i<n;i++)if((cols[j]>>BigInt(i))&1n)rows[i]|=1n<<BigInt(j);return rows;}
function applyCols(cols,x){let y=0n;for(let j=0;j<cols.length;j++)if((x>>BigInt(j))&1n)y^=cols[j];return y;}
function basisInverse(cols){const echelon=Array(128).fill(0n),trans=Array(128).fill(0n);
 for(let j=0;j<128;j++){let v=cols[j],t=1n<<BigInt(j);for(let i=127;i>=0;i--){if(!((v>>BigInt(i))&1n))continue;if(echelon[i]){v^=echelon[i];t^=trans[i];}else{echelon[i]=v;trans[i]=t;break;}}}
 ok(echelon.every(x=>x!==0n),'tower basis rank');
 return x=>{let t=0n;for(let i=127;i>=0;i--)if((x>>BigInt(i))&1n){x^=echelon[i];t^=trans[i];}ok(x===0n);return t;};
}
let TOWER=null;
function tower(){
 if(TOWER)return TOWER;
 // Find a primitive subfield element by projection; then choose an AES root.
 let gen=0n;
 for(let a=2n;a<256n&&!gen;a++){const b=pow(a,MASK/255n);if(b!==0n&&[3n,5n,17n].every(p=>pow(b,255n/p)!==1n))gen=b;}
 ok(gen!==0n,'primitive subfield generator');
 let root=0n,a=1n;
 for(let i=0;i<255;i++,a=r128(a,gen)){if((pow(a,8n)^pow(a,4n)^pow(a,3n)^a^1n)===0n){root=a;break;}}
 ok(root!==0n,'AES root');
 const e=[1n];for(let i=1;i<8;i++)e.push(r128(e[i-1],root));
 const emb=Array.from({length:256},(_,x)=>applyCols(e,BigInt(x)));
 const xp=[1n];for(let i=1;i<=254;i++)xp.push(r128(xp[i-1],2n));
 const basis=Array.from({length:128},(_,j)=>r128(xp[Math.floor(j/8)],e[j%8]));
 const inv=basisInverse(basis);
 for(let i=0;i<128;i++)ok(inv(basis[i])===(1n<<BigInt(i)),'basis inverse');
 const points=Array.from({length:31},(_,i)=>i);
 const preCols=Array.from({length:128},(_,j)=>{
  const c=bytes128(inv(1n<<BigInt(j)));return points.reduce((z,t,i)=>z^(BigInt(eval8(c,t))<<BigInt(8*i)),0n);
 });
 const postCols=[],postTables=[];
 for(const p of points){
  let l=[1],den=1;
  for(const q of points)if(q!==p){
   const n=Array(l.length+1).fill(0);
   for(let k=0;k<l.length;k++){n[k]^=r8(l[k],q);n[k+1]^=l[k];}
   l=n;den=r8(den,p^q);
  }
  ok(den!==0);l=l.map(c=>r8(c,p8(den,254)));
  for(const q of points)ok(eval8(l,q)===Number(p===q),'interpolation cardinality');
  const block=Array.from({length:8},(_,j)=>l.reduce((z,c,k)=>z^r128(emb[r8(c,1<<j)],xp[k]),0n));
  postCols.push(...block);postTables.push(Array.from({length:256},(_,j)=>applyCols(block,BigInt(j))));
 }
 // Exact verification of the multiplication tensor on all 128² basis pairs.
 const preBytes=preCols.map(x=>Array.from({length:31},(_,i)=>Number(x>>BigInt(8*i)&255n)));
 for(let i=0;i<128;i++)for(let j=0;j<128;j++){
  let z=0n;for(let k=0;k<31;k++)z^=postTables[k][r8(preBytes[i][k],preBytes[j][k])];
  ok(z===xp[i+j],'tensor coefficient '+i+','+j);
 }
 TOWER={root,pre:rowsFromCols(preCols,248),post:rowsFromCols(postCols,128)};
 return TOWER;
}
// Linear XOR compiler. Memoized subset XORs in disjoint small blocks (public masks).
function linear(g,a,rows,k=5){
 ok(k>=1&&k<=8);const chunks=[];
 for(let i=0;i<a.length;i+=k){
  const w=a.slice(i,i+k),memo=new Map([[0,0]]);
  const get=m=>{if(memo.has(m))return memo.get(m);const low=m&-m;
    const y=g.xor(w[31-Math.clz32(low)],get(m^low));memo.set(m,y);return y;};
  chunks.push(get);
 }
 return rows.map(r=>{let y=0;for(let i=0;i<chunks.length;i++){y=g.xor(y,chunks[i](Number(r&BigInt((1<<k)-1))));r>>=BigInt(k);}ok(r===0n,'linear map width');return y;});
}
function product(g,a,b,school=false){
 const n=a.length;ok(n===b.length&&n>0&&(n&(n-1))===0);
 if(n===1)return [g.and(a[0],b[0])];
 if(school){const o=Array(2*n-1).fill(0);for(let i=0;i<n;i++)for(let j=0;j<n;j++)o[i+j]=g.xor(o[i+j],g.and(a[i],b[j]));return o;}
 const h=n/2,l=product(g,a.slice(0,h),b.slice(0,h)),r=product(g,a.slice(h),b.slice(h));
 const m=product(g,xor(g,a.slice(0,h),a.slice(h)),xor(g,b.slice(0,h),b.slice(h)));
 const o=Array(2*n-1).fill(0);
 for(const [p,s] of [[l,0],[r,2*h],[m,h],[l,h],[r,h]])for(let i=0;i<p.length;i++)o[s+i]=g.xor(o[s+i],p[i]);
 return o;
}
function reduce(g,p,n,taps){const r=p.slice();for(let i=r.length-1;i>=n;i--)for(const j of taps)r[i-n+j]=g.xor(r[i-n+j],r[i]);return r.slice(0,n);}
function mul(g,a,b,scheme='eval31',k=5){
 ok(a.length===128&&b.length===128);
 if(scheme!=='eval31'){ok(scheme==='schoolbook'||scheme==='karatsuba');return reduce(g,product(g,a,b,scheme==='schoolbook'),128,[0,1,2,7]);}
 const t=tower(),x=linear(g,a,t.pre,k),y=linear(g,b,t.pre,k),p=[];
 for(let i=0;i<248;i+=8)p.push(...reduce(g,product(g,x.slice(i,i+8),y.slice(i,i+8)),8,[0,1,3,4]));
 return linear(g,p,t.post,k);
}
const linCache=new Map();
function constant(g,a,c,k=5){
 const key='c'+hx(c);if(!linCache.has(key))linCache.set(key,rowsFromCols(Array.from({length:128},(_,i)=>r128(1n<<BigInt(i),c)),128));
 return linear(g,a,linCache.get(key),k);
}
function square(g,a){const p=Array(255).fill(0);for(let i=0;i<128;i++)p[2*i]=a[i];return reduce(g,p,128,[0,1,2,7]);}
const frobCache=new Map();
function frob(g,a,n,k=5){
 ok(n>=0&&n<=127);
 if(n<=2){for(let i=0;i<n;i++)a=square(g,a);return a;}
 if(!frobCache.has(n)){
  const cols=Array.from({length:128},(_,i)=>pow(1n<<BigInt(i),1n<<BigInt(n)));
  frobCache.set(n,rowsFromCols(cols,128));
 }
 return linear(g,a,frobCache.get(n),k);
}
// Addition chain for 127: 1,2,3,6,7,14,28,56,63,126,127.
// A_j = a^(2^j-1), A_{i+j}=A_i^(2^j)*A_j. Ten dynamic products.
const CHAIN=[[2,1,1],[3,2,1],[6,3,3],[7,6,1],[14,7,7],[28,14,14],[56,28,28],[63,56,7],[126,63,63],[127,126,1]];
function nonzero(g,a){let z=0;for(const x of a)z=g.xor(g.xor(z,x),g.and(z,x));return z;}
function invert(g,a,scheme='eval31',k=5){
 const m=new Map([[1,a]]);
 for(const [c,i,j] of CHAIN)m.set(c,mul(g,frob(g,m.get(i),j,k),m.get(j),scheme,k));
 return {v:square(g,m.get(127)),valid:nonzero(g,a)};
}
function nr(g,a){const r=a.slice(1).concat([0]);for(const i of [0,1,6,127])r[i]=g.xor(r[i],a[0]);return r;}
function mul256(g,a,b,scheme='eval31',k=5){
 const p=mul(g,a[0],b[0],scheme,k),q=mul(g,a[1],b[1],scheme,k),r=mul(g,xor(g,a[0],a[1]),xor(g,b[0],b[1]),scheme,k);
 return [xor(g,p,nr(g,q)),xor(g,p,r)];
}
function ref256(a,b){const p=r128(a[0],b[0]),q=r128(a[1],b[1]);return [p^r128(NR,q),r128(a[0],b[1])^r128(a[1],b[0])^q];}
function sq256(g,a){const p=square(g,a[0]),q=square(g,a[1]);return [xor(g,p,nr(g,q)),q];}
function makeRng(){let x=0x243f6a8885a308d313198a2e03707344n;return ()=>{x^=x<<13n&MASK;x^=x>>7n;x^=x<<17n&MASK;x&=MASK;return x;};}
function multiplyCase(a,b,scheme,k=5,sink=null){
 const g=new Gates(sink),x=dynamic(g,a),y=dynamic(g,b),out=mul(g,x,y,scheme,k);
 ok(reveal(out)===r128(a,b),'F128 '+scheme);
 return {g,out,stats:g.stats()};
}
function run(){
 const t=tower(),rng=makeRng(),a=rng(),b=rng();
 const school=multiplyCase(a,b,'schoolbook').stats,kar=multiplyCase(a,b,'karatsuba').stats;
 const sweep=[1,2,3,4,5,6,7,8].map(k=>({k,...multiplyCase(a,b,'eval31',k).stats}));
 const best=sweep.reduce((a,b)=>a.xors<=b.xors?a:b),k=best.k;
 ok(best.ands===31*27&&kar.ands===2187&&school.ands===16384,'AND count');
 const cases=[[0n,0n],[1n,MASK],[1n<<127n,2n],[MASK,MASK],[0n,MASK],...Array.from({length:32},()=>[rng(),rng()])];
 for(const [x,y] of cases){const s=multiplyCase(x,y,'eval31',k).stats;ok(JSON.stringify(s)===JSON.stringify(Object.fromEntries(Object.entries(best).filter(([n])=>n!=='k'))),'data-dependent topology');}
 const g=new Gates(),x=dynamic(g,a);let y=square(g,x);ok(reveal(y)===r128(a,a)&&g.ands===0,'square');
 const sq=g.stats();y=constant(g,x,b,k);ok(reveal(y)===r128(a,b)&&g.ands===0,'constant');
 const constStats={ands:g.ands-sq.ands,xors:g.xors-sq.xors};
 let invStats=null;
 for(const a of [0n,1n,1n<<127n,rng(),rng()]){
  const g=new Gates(),x=dynamic(g,a),v=invert(g,x,'eval31',k);
  ok(reveal(v.v)===(a?pow(a,MASK-1n):0n)&&v.valid%2===Number(a!==0n),'inverse');
  if(a)ok(r128(reveal(v.v),a)===1n,'inverse check');
  if(invStats)ok(JSON.stringify(invStats)===JSON.stringify(g.stats()),'inverse topology');
  invStats=g.stats();
 }
 let extStats=null,extSq=null;
 for(let i=0;i<12;i++){
  const a=i===0?[0n,1n]:[rng(),rng()],b=i===0?[0n,1n]:[rng(),rng()],g=new Gates();
  const aw=a.map(x=>dynamic(g,x)),bw=b.map(x=>dynamic(g,x)),v=mul256(g,aw,bw,'eval31',k);
  ok(v.map(reveal).every((x,j)=>x===ref256(a,b)[j]),'F256 multiplication');
  if(extStats)ok(JSON.stringify(extStats)===JSON.stringify(g.stats()),'F256 topology');extStats=g.stats();
  const s=sq256(g,aw);ok(s.map(reveal).every((x,j)=>x===ref256(a,a)[j]),'F256 square');
  extSq={ands:g.ands-extStats.ands,xors:g.xors-extStats.xors};
 }
 return {status:'PARTIAL_FIELD_GATE_MODEL',aes_subfield_root:hx(t.root),basis_rank:128,bilinear_basis_pairs:16384,interpolation_cardinality_checks:961,
 schoolbook:school,karatsuba:kar,eval31_sweep:sweep,chosen_chunk:k,eval31:best,dynamic_pairs:cases.length,
 square:{ands:sq.ands,xors:sq.xors},constant_multiply:constStats,inversion:{...invStats,base_products:10,cases:5,zero_flag:true},
 extension_multiply:{...extStats,cases:12},extension_square:extSq,
 native_rust_parity:false,garbled_execution:false,physical_ciphertext_bytes:null,security_qualification:'UNVERIFIED',custody_authorized:false,release_qualified:false,public_broadcast_allowed:false};
}
// Disposable public fixture with graph and clear choices for a later GSV harness.
// Output map and graph are input-value independent; no active labels are produced.
function fixture(a,b,k=6,scheme='eval31'){
 const gates=[];const {g,out}=multiplyCase(a,b,scheme,k,(op,id,x,y)=>gates.push([op,id,x,y]));
 return {schema:'pqgc06-f128-graph/v1',inputs:g.inputs,graph:gates,outputs:out.map(w=>w<2?w:Math.floor(w/2)+1),
  choices:bytes128(a).concat(bytes128(b)).flatMap(x=>Array.from({length:8},(_,i)=>x>>i&1)),expected:hx(r128(a,b)),stats:g.stats()};
}

// Independently check the wire outputs against native flock-field in hosted CI.
function nativeVectors(){
 const rng=makeRng(),cases=[];
 const add=(op,a,b,result)=>cases.push({op,a:a.map(hx),b:b.map(hx),result:result.map(hx)});
 for(const [a,b] of [[0n,0n],[1n,MASK],[1n<<127n,2n],[MASK,MASK],[0n,MASK],...Array.from({length:32},()=>[rng(),rng()])]){
   let g=new Gates();add('mul128',[a],[b],[reveal(mul(g,dynamic(g,a),dynamic(g,b),'eval31',6))]);
 }
 for(const a of [0n,1n,1n<<127n,rng(),rng()]){
   const g=new Gates(),x=dynamic(g,a),v=invert(g,x,'eval31',6);
   add('inv128',[a],[],[reveal(v.v)]);
   add('square128',[a],[],[reveal(square(g,x))]);
   const c=rng();add('mul128',[a],[c],[reveal(constant(g,x,c,6))]);
 }
 for(let i=0;i<12;i++){
   const a=i===0?[0n,1n]:[rng(),rng()],b=i===0?[0n,1n]:[rng(),rng()];
   const g=new Gates(),x=a.map(v=>dynamic(g,v)),y=b.map(v=>dynamic(g,v));
   add('mul256',a,b,mul256(g,x,y,'eval31',6).map(reveal));
   add('mul256',a,a,sq256(g,x).map(reveal));
 }
 return {schema:'pqgc06c2-native-vectors/v1',cases};
}

module.exports={nativeVectors,tower,mul,square,constant,frob,invert,mul256,sq256,run,fixture,r128,ref256,hx};
if(require.main===module){
 if(process.argv[2]==='--native-vectors')console.log(JSON.stringify(nativeVectors()));
 else if(process.argv[2]==='--fixture'){
  const scheme=process.argv[3]||'eval31',i=Number(process.argv[4]||0);
  const cases=[[0x123456789abcdef0123456789abcdef0n,0xfedcba9876543210fedcba9876543210n],[0n,MASK],[1n<<127n,2n]];
  ok(Number.isInteger(i)&&i>=0&&i<cases.length,'fixture index');
  const f=fixture(...cases[i],6,scheme);
  console.log(JSON.stringify(f));
 }else console.log(JSON.stringify(run(),null,2));
}
