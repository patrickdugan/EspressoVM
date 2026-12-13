'use strict';
// PQGC-06-C1. Streaming clear gate backend; not a garbled Flock verifier.
// A wire is 2*serial+bit, with constants 0 and 1. Graph decisions use wire
// identity and public shapes only; the low bit is for clear evaluation.
const IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const PERM=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
const IDS=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
function check(ok,msg='invariant'){if(!ok)throw Error(msg);}
function hex(a){return a.map(x=>x.toString(16).padStart(2,'0')).join('');}
function ascii(s){return Array.from(s,c=>{check(c.charCodeAt(0)<128);return c.charCodeAt(0);});}
function le(n,k){let x=BigInt(n);check(x>=0n&&x<(1n<<BigInt(8*k)));return Array.from({length:k},(_,i)=>Number(x>>BigInt(8*i)&255n));}
const val=w=>w%2, id=w=>w<2?w:Math.floor(w/2)+1;
class Gates{
 constructor(sink=null){this.next=1;this.inputs=0;this.xors=0;this.ands=0;this.compressions=0;this.shape32=2166136261;this.sink=sink;}
 emit(op,v,a=0,b=0){const w=2*this.next++ + v;check(Number.isSafeInteger(w));for(const x of [op,id(w),id(a),id(b)])this.shape32=Math.imul(this.shape32^x,16777619)>>>0;if(this.sink)this.sink(op,id(w),id(a),id(b));return w;}
 input(v){this.inputs++;return this.emit(0,v);}
 xor(a,b){if(a===b)return 0;if(a===0)return b;if(b===0)return a;if(a<2&&b<2)return a^b;this.xors++;return this.emit(1,val(a)^val(b),a,b);}
 and(a,b){if(a===0||b===0)return 0;if(a===1)return b;if(b===1||a===b)return a;this.ands++;return this.emit(2,val(a)&val(b),a,b);}
 not(a){return this.xor(a,1);}
 bytes(b,d=false){return Array.from(b,v=>{check(Number.isInteger(v)&&v>=0&&v<256);return Array.from({length:8},(_,i)=>d?this.input(v>>i&1):v>>i&1);});}
 word(x){return Array.from({length:32},(_,i)=>x>>>i&1);}
 stats(){return {inputs:this.inputs,xors:this.xors,ands:this.ands,compressions:this.compressions,shape32:this.shape32};}
}
const reveal=b=>b.map(w=>w.reduce((x,y,i)=>x+(val(y)<<i),0));
const words=b=>Array.from({length:b.length/4},(_,i)=>b.slice(i*4,i*4+4).flat());
const bytes=w=>w.flatMap(a=>Array.from({length:4},(_,i)=>a.slice(i*8,i*8+8)));
const wx=(g,a,b)=>a.map((v,i)=>g.xor(v,b[i]));
const rr=(a,n)=>a.slice(n).concat(a.slice(0,n));
// maj(a,b,c)=a XOR ((a XOR b) AND (a XOR c)).
function add(g,a,b){let c=0;const out=[];for(let i=0;i<32;i++){const p=g.xor(a[i],b[i]);out.push(g.xor(p,c));if(i<31)c=g.xor(a[i],g.and(p,g.xor(a[i],c)));}return out;}
function compress(g,o,root=null){
 g.compressions++;const ctr=root===null?o.index:root;
 const v=o.cv.concat(IV.slice(0,4).map(x=>g.word(x)),[ctr>>>0,Math.floor(ctr/4294967296)>>>0,o.len,o.flags|(root===null?0:8)].map(x=>g.word(x)));
 let m=o.block;
 function mix([a,b,c,d],x,y){
  v[a]=add(g,add(g,v[a],v[b]),x);v[d]=rr(wx(g,v[d],v[a]),16);v[c]=add(g,v[c],v[d]);v[b]=rr(wx(g,v[b],v[c]),12);
  v[a]=add(g,add(g,v[a],v[b]),y);v[d]=rr(wx(g,v[d],v[a]),8);v[c]=add(g,v[c],v[d]);v[b]=rr(wx(g,v[b],v[c]),7);
 }
 for(let r=0;r<7;r++){IDS.forEach((a,i)=>mix(a,m[2*i],m[2*i+1]));m=PERM.map(i=>m[i]);}
 return v.slice(0,8).map((w,i)=>wx(g,w,v[i+8])).concat(v.slice(8).map((w,i)=>wx(g,w,o.cv[i])));
}
const cv=(g,o)=>compress(g,o).slice(0,8);
const parent=(g,l,r)=>({cv:IV.map(x=>g.word(x)),block:l.concat(r),index:0,len:64,flags:4});
class CachedXof{
 constructor(g){this.g=g;this.chain=IV.map(x=>g.word(x));this.block=[];this.blocks=0;this.index=0;this.stack=[];this.total=0;this.root=null;}
 output(end){const b=this.block.concat(this.g.bytes(Array(64-this.block.length).fill(0)));return {cv:this.chain,block:words(b),index:this.index,len:this.block.length,flags:(this.blocks===0?1:0)|(end?2:0)};}
 advance(){
  check(this.block.length===64);
  if(this.blocks===15){let r=cv(this.g,this.output(true)),n=this.index+1;while(n%2===0){check(this.stack.length);r=cv(this.g,parent(this.g,this.stack.pop(),r));n/=2;}this.stack.push(r);this.index++;this.chain=IV.map(x=>this.g.word(x));this.blocks=0;}
  else{this.chain=cv(this.g,this.output(false));this.blocks++;}this.block=[];
 }
 append(b){check(this.total+b.length<=1048576,'transcript bound');if(b.length)this.root=null;for(const x of b){check(x.length===8);if(this.block.length===64)this.advance();this.block.push(x);this.total++;}return this;}
 rootOutput(){if(this.root!==null)return this.root;let o=this.output(true);for(let i=this.stack.length-1;i>=0;i--)o=parent(this.g,this.stack[i],cv(this.g,o));this.root=o;return o;}
 xof(n){check(Number.isInteger(n)&&n>0&&n<=16384,'squeeze bound');const o=this.rootOutput(),out=[];for(let i=0;i<Math.ceil(n/64);i++)out.push(...bytes(compress(this.g,o,i)));return out.slice(0,n);}
}
// Flock's separate non-root, index-zero chunk CVs, folded left.
function publicDigest(g,b){check(b.length>0&&b.length<=1048576);let a=null;for(let i=0;i<b.length;i+=1024){let h=new CachedXof(g).append(b.slice(i,i+1024)),x=cv(g,h.output(true));a=a===null?x:cv(g,parent(g,a,x));}return bytes(a);}
function header(g,o,k,n){return g.bytes([o,k,0,0,0,0,0,0].concat(le(n,8)));}
function frame(g,o,b){return header(g,o,0,b.length).concat(b,g.bytes(Array((16-b.length%16)%16).fill(0)));}
function below(g,b,target){check(b.length===8);const t=le(target,8).reverse();let lt=0,eq=1;for(let i=0;i<8;i++)for(let j=7;j>=0;j--){const x=b[i][j],k=t[i]>>j&1;if(k)lt=g.xor(lt,g.and(eq,g.not(x)));eq=g.and(eq,k?x:g.not(x));}return lt;}
function zeros(g,b,n){check(Number.isInteger(n)&&n>=0&&n<=b.length*8);let r=1;for(let i=0;i<n;i++)r=g.and(r,g.not(b[Math.floor(i/8)][7-i%8]));return r;}
class Transcript{
 constructor(g,domain){this.g=g;this.hash=new CachedXof(g).append(frame(g,1,g.bytes(ascii(domain))));this.last=[];this.accept=1;this.children=new Set();this.parent=null;this.closed=false;}
 open(){check(!this.closed,'closed');}
 label(s){this.open();this.last=[];this.hash.append(frame(this.g,2,this.g.bytes(ascii(s))));}
 observeBytes(b){this.open();this.last=[];this.hash.append(frame(this.g,5,b));}
 observe(w,slice=false){this.open();check(w.length>0&&(slice||w.length===1)&&w.every(x=>x.length===16));this.last=[];this.hash.append(header(this.g,3,slice?2:1,w.length).concat(w.flat()));}
 squeeze(n=1,slice=false){this.open();check(Number.isInteger(n)&&n>0&&(slice||n===1));this.hash.append(header(this.g,4,slice?2:1,n));const b=this.hash.xof(16*n),out=Array.from({length:n},(_,i)=>b.slice(16*i,16*i+16));this.last=slice?[]:this.last.concat(out).slice(-2);return out;}
 pow(nonce,policy){
  this.open();check(nonce.length===8);let pass;
  if(policy.bits===0)pass=zeros(this.g,nonce,64);
  else{const h=new CachedXof(this.g).append(this.hash.xof(32).concat(nonce,this.g.bytes(Array(24).fill(0)))).xof(32).slice(0,8);
  if(Object.prototype.hasOwnProperty.call(policy,'target'))pass=below(this.g,h,policy.target);else{check(policy.bits>=1&&policy.bits<=64);pass=zeros(this.g,h,policy.bits);}}
  this.accept=this.g.and(this.accept,pass);this.observeBytes(nonce);return pass;
 }
 fork(domain){this.open();check(this.last.length===2,'seed');const c=new Transcript(this.g,domain);c.parent=this;this.children.add(c);for(const w of this.last)c.observe([w]);this.last=[];return c;}
 merge(c){this.open();check(c.parent===this&&this.children.has(c)&&!c.closed&&c.last.length===2&&c.children.size===0,'join');this.accept=this.g.and(this.accept,c.accept);for(const w of c.last)this.observe([w]);this.children.delete(c);c.closed=true;}
 verdict(){this.open();check(this.children.size===0,'unmerged child');return this.accept;}
}
function throws(fn){let t=false;try{fn();}catch(e){t=true;}check(t,'expected rejection');}

const KAT=[[0,"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b"],[1,"2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"],[63,"e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],[64,"4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],[65,"de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],[1023,"10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"],[1024,"42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],[1025,"d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b"],[2048,"e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],[2049,"5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"],[3072,"b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"],[3073,"7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"],[4096,"015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"],[4097,"9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"]];

function run(){
 const kg=new Gates(),kh=new CachedXof(kg),inp=kg.bytes(Array.from({length:4097},(_,i)=>i%251),true);let at=0;
 for(const [n,h] of KAT){kh.append(inp.slice(at,n));at=n;check(hex(reveal(kh.xof(h.length/2)))===h,'KAT '+n);}
 function bench(cached,flip=false){
  const g=new Gates(),h=new CachedXof(g),i=g.bytes(Array.from({length:4608},(_,j)=>(j*13+(flip?1:0))%256),true),out=[];
  for(let n=4096;n<=4608;n+=64){const x=cached?h.append(i.slice(h.total,n)):new CachedXof(g).append(i.slice(0,n));out.push(hex(reveal(x.xof(32))));}
  return {out,stats:g.stats()};
 }
 const a=bench(true),b=bench(false),m=bench(true,true);
 check(JSON.stringify(a.out)===JSON.stringify(b.out),'cache');check(JSON.stringify(a.out)!==JSON.stringify(m.out),'mutation');check(JSON.stringify(a.stats)===JSON.stringify(m.stats),'topology');check(a.stats.ands<b.stats.ands);
 const g=new Gates(),t=new Transcript(g,'test-domain'),s=new Gates();let raw=[];
 const head=(o,k,n)=>[o,k,0,0,0,0,0,0].concat(le(n,8));
 const f=(o,b)=>head(o,0,b.length).concat(b,Array((16-b.length%16)%16).fill(0));
 raw.push(...f(1,ascii('test-domain')));t.label('label');raw.push(...f(2,ascii('label')));
 t.observeBytes(g.bytes([1,2,3],true));raw.push(...f(5,[1,2,3]));
 t.observe([g.bytes(le(257,16),true)]);raw.push(...head(3,1,1),...le(257,16));
 t.observe([g.bytes(le(1,16),true),g.bytes(le(2,16),true)],true);raw.push(...head(3,2,2),...le(1,16),...le(2,16));
 raw.push(...head(4,2,5));check(hex(reveal(t.squeeze(5,true).flat()))===hex(reveal(new CachedXof(s).append(s.bytes(raw)).xof(80))),'framing');
 function forkCase(flip,bad){
  const g=new Gates(),p=new Transcript(g,'test-domain');p.observeBytes(g.bytes([flip?18:17],true));p.squeeze();p.squeeze();
  const c=p.fork('flock-par-wiring-v1');throws(()=>p.verdict());c.observeBytes(g.bytes([3,4,5],true));c.pow(g.bytes([bad?1:0,0,0,0,0,0,0,0],true),{bits:0});c.squeeze();c.squeeze();p.merge(c);throws(()=>p.merge(c));throws(()=>c.squeeze());return {out:hex(reveal(p.squeeze().flat())),pass:val(p.verdict()),stats:g.stats()};
 }
 const f0=forkCase(false,false),f1=forkCase(true,false),f2=forkCase(false,true);
 check(f0.pass===1&&f1.pass===1&&f2.pass===0&&f0.out!==f1.out,'fork');check(JSON.stringify(f0.stats)===JSON.stringify(f1.stats)&&JSON.stringify(f0.stats)===JSON.stringify(f2.stats),'fork topology');
 for(const [x,y,w] of [[0n,0n,0],[0n,1n,1],[1n,1n,0],[1n,2n,1],[255n,256n,1],[256n,255n,0],[2n**64n-1n,2n**64n-1n,0]]){const g=new Gates();check(val(below(g,g.bytes(le(x,8).reverse(),true),y))===w,'strict target');}
 const ng=new Gates(),nt=new Transcript(ng,'nonce-domain');nt.observeBytes(ng.bytes([9,10],true));
 const nn=[1,2,3,4,5,6,7,8],sc=new Gates(),hh=reveal(new CachedXof(sc).append(sc.bytes(reveal(nt.hash.xof(32)).concat(nn,Array(24).fill(0)))).xof(32));
 const top=hh.slice(0,8).reduce((z,x)=>(z<<8n)|BigInt(x),0n);
 check(val(nt.pow(ng.bytes(nn,true),{target:top}))===0,'equal target');
 const ng2=new Gates(),nt2=new Transcript(ng2,'nonce-domain');nt2.observeBytes(ng2.bytes([9,10],true));check(top<2n**64n-1n&&val(nt2.pow(ng2.bytes(nn,true),{target:top+1n}))===1,'below target');
 const pg=new Gates(),pi=pg.bytes(Array.from({length:2049},(_,i)=>i%251),true);check(hex(reveal(publicDigest(pg,pi)))!==hex(reveal(new CachedXof(pg).append(pi).xof(32))),'public digest');
 return {status:'PARTIAL_CLEAR_GATE_MODEL',official_kats:KAT.length,cache_squeezes:9,cache:a.stats,rebuild:b.stats,cache_outputs_equal:true,mutation_topology_equal:true,mutation_changes_outputs:true,transcript_framing_match:true,fork_merge_and_pow_controls:true,exact_target_controls:7,exact_pow_digest_controls:2,public_digest_differs_from_root:true,full_flock_native_tape_match:false,garbled_execution:false,physical_ciphertext_bytes:null,custody_authorized:false,settlement_authorized:false,release_qualified:false,public_broadcast_allowed:false,security_qualification:'UNVERIFIED'};
}
if(typeof module!=='undefined')module.exports={Gates,CachedXof,Transcript,publicDigest,run};
if(typeof require!=='undefined'&&require.main===module)console.log(JSON.stringify(run(),null,2));
