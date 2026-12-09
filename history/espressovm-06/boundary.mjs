// EspressoVM-06: deterministic synthetic number and partition checks.
function audit(){
 const check=(p,m)=>{if(!p)throw Error(m)};
 // Bitcoin Script signed-magnitude integer encoding, modeled as bytes.
 // No scripts, keys, signatures, hashes, transactions or network.
 function encode(x){
  if(!Number.isSafeInteger(x))throw Error("unsafe integer");
  if(x===0)return [];
  const neg=x<0;let a=Math.abs(x),out=[];
  while(a){out.push(a%256);a=Math.floor(a/256)}
  if(out.at(-1)&128)out.push(neg?128:0);
  else if(neg)out[out.length-1]|=128;
  return out;
 }
 function decode(b){
  if(!b.length)return 0;
  let v=0;for(let i=0;i<b.length;i++)v+=(i===b.length-1?b[i]&127:b[i])*256**i;
  return b.at(-1)&128?-v:v;
 }
 const minimal=b=>!b.length||(b.at(-1)&127)!==0||(b.length>1&&(b.at(-2)&128)!==0);
 const same=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
 let raw=0,canonical=0,noncanonical=0;
 function numberCase(b){
  raw++;
  const v=decode(b),encoded=encode(v),isCanonical=same(encoded,b);
  check(minimal(b)===isCanonical,"minimality");
  check(decode(encoded)===v,"roundtrip");
  if(isCanonical)canonical++;else noncanonical++;
 }
 numberCase([]);
 for(let a=0;a<256;a++){
  numberCase([a]);
  for(let b=0;b<256;b++)numberCase([a,b]);
 }
 const edges=[-2147483648,-2147483647,-32768,-32767,-256,-255,-128,-127,-1,0,1,127,128,255,256,32767,32768,2147483647,2147483648];
 for(const n of edges){
  const b=encode(n);
  check(decode(b)===n&&minimal(b),"edge roundtrip");
  check((b.length<=4)===(Math.abs(n)<=2147483647),"four-byte boundary");
 }
 // Full intended witness role counts, after the wrapper consumes its prefix.
 // This is a schema contract; an on-chain acceptance does not prove the contract.
 const profiles=[
  {
    "id": "tags8_422_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "reserve",
    "branch": "A",
    "extra": 3
  },
  {
    "id": "tags8_422_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "reserve",
    "branch": "B",
    "extra": 3
  },
  {
    "id": "tags8_224_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "reserve",
    "branch": "A",
    "extra": 3
  },
  {
    "id": "tags8_224_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "reserve",
    "branch": "B",
    "extra": 3
  },
  {
    "id": "tags8_422_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "assertion",
    "branch": "recovery",
    "extra": 4
  },
  {
    "id": "tags8_422_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "assertion",
    "branch": "release",
    "extra": 1
  },
  {
    "id": "tags8_224_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "assertion",
    "branch": "recovery",
    "extra": 4
  },
  {
    "id": "tags8_224_n74",
    "h": 8,
    "g": 3,
    "n": 74,
    "wrapper": "assertion",
    "branch": "release",
    "extra": 1
  },
  {
    "id": "tags9_424_n56",
    "h": 9,
    "g": 3,
    "n": 56,
    "wrapper": "reserve",
    "branch": "A",
    "extra": 3
  },
  {
    "id": "tags9_424_n56",
    "h": 9,
    "g": 3,
    "n": 56,
    "wrapper": "reserve",
    "branch": "B",
    "extra": 3
  },
  {
    "id": "tags9_424_n48",
    "h": 9,
    "g": 3,
    "n": 48,
    "wrapper": "assertion",
    "branch": "recovery",
    "extra": 4
  },
  {
    "id": "tags9_424_n48",
    "h": 9,
    "g": 3,
    "n": 48,
    "wrapper": "assertion",
    "branch": "release",
    "extra": 1
  }
];
 const schemaRows=profiles.map(p=>{
  const body=1+p.g+5*p.h, witness=body+p.extra;
  check(witness<=100,"witness item budget");
  return {...p,body_items:body,total_items_excluding_script:witness,selection_removals:p.h+p.g,remaining_commitments:p.n-p.h-p.g};
 });
 // Generic complete layout partition. This is deliberately independent of
 // Espresso's concrete witness bytes. Exhaustively compare a reference pool
 // boundary to a whole-stack selection under a disjoint-value premise.
 let cases=0,inPool=0,outside=0,invalid=0,removals=0;
 for(let a=0;a<=8;a++)for(let p=1;p<=16;p++)for(let b=0;b<=8;b++){
  const above=Array.from({length:a},(_,i)=>"A"+i);
  const pool=Array.from({length:p},(_,i)=>"P"+i);
  const below=Array.from({length:b},(_,i)=>"B"+i);
  const stack=[...above,...pool,...below];
  for(let i=-1;i<=stack.length;i++){
   cases++;
   const chosen=i>=0&&i<stack.length?stack[i]:undefined;
   if(chosen===undefined){invalid++;continue}
   const expected=i>=a&&i<a+p;
   const member=pool.includes(chosen);
   check(member===expected,"partition selection disagreement");
   if(member){
    inPool++;
    const rank=i-a;
    const whole=stack.slice();whole.splice(i,1);
    const reduced=pool.slice();reduced.splice(rank,1);
    check(whole.join("|")===[...above,...reduced,...below].join("|"),"erase boundary");
    removals++;
   }else outside++;
  }
 }
 // Conditional proof premise: the accepted selected value cannot match a
 // value outside the pool. A length-only abstraction is insufficient.
 // Test the implication over all three region memberships, including
 // deliberately overlapping abstract values as a negative premise control.
 let premiseCases=0,premiseSatisfied=0,premiseUnavailable=0;
 for(let i=0;i<3;i++)for(let m=1;m<8;m++){
  if(!(m&(1<<i)))continue;
  premiseCases++;
  const disjoint=(m&5)===0;
  if(disjoint){premiseSatisfied++;check(i===1,"invalid conditional implication")}
  else premiseUnavailable++;
 }
 return {schema:"espressovm06-v1",evidence_level:"synthetic byte-number and conditional stack-partition model",
  source_revision:"b2b6023d6415a30bdc6a38b3240cceb7b33e342b",upstream_revision:"3580b122962cca4089b92ae11cbd0ab1791682c5",
  numeric:{raw_encodings:raw,minimal:canonical,nonminimal:noncanonical,edge_roundtrips:edges.length,operand_bytes:4},
  witness_schema:schemaRows,
  pool_boundary:{cases,in_pool:inPool,outside,invalid,removal_checks:removals,mismatches:0,premise_cases:premiseCases,premise_satisfied:premiseSatisfied,premise_unavailable:premiseUnavailable},
  full_script_refinement:false,cryptographic_bounds_derived:0,native_executions:0,qualified_layouts:0};
}
console.log(JSON.stringify(audit(),null,2));
