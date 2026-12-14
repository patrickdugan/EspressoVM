// QPROOF-01: abstract settled, signature-valid receipts; synthetic data only.
function run() {
  const H=6; let checks=0;
  const eq=(a,b,label)=>{checks++;if(a!==b)throw Error(label+': '+a+' != '+b)};
  function standing(own,rival,cutoff){
    if(rival!==null&&rival<own)return 'superseded';
    if(rival!==null&&rival===own)return 'tied';
    if(cutoff===null)return 'conflicts-unknown';
    if(own>cutoff)return 'after-cutoff';
    return 'standing';
  }
  const accept=(own,rival,cutoff)=>standing(own,rival,cutoff)==='standing';
  const intervals=[],cases=[];
  for(let c=1;c<H;c++)for(let h=1;h<=c;h++){
    intervals.push({h,c});
    for(let a=c+1;a<=H;a++)cases.push({h,c,a});
  }
  eq(standing(2,2,4),'tied','same-height competing keys');
  eq(standing(2,null,null),'conflicts-unknown','unset cutoff');
  const single={worlds:cases.length,presentations:0,attacker_accepted:0,honest_accepted:0};
  const two={view_pairs:0,distinct_key_acceptance:0,common_cutoff_pairs:0,
    common_cutoff_distinct_key_acceptance:0,disagreement_on_competitor:0};
  for(const {h,c,a} of cases){
    for(let q=0;q<=H;q++)for(const seesHonest of [false,true])for(const seesRival of [false,true]){
      const x=accept(h,seesRival?a:null,q),y=accept(a,seesHonest?h:null,q);
      single.presentations++;single.honest_accepted+=+x;single.attacker_accepted+=+y;
      eq(x,h<=q,'honest acceptance');
      eq(y,a<=q&&!seesHonest,'competitor acceptance');
      if(q<=c||seesHonest)eq(y,false,'sufficient safety');
    }
    for(let q1=0;q1<=H;q1++)for(let q2=0;q2<=H;q2++)for(let mask=0;mask<16;mask++){
      const e1=!!(mask&1),r1=!!(mask&2),e2=!!(mask&4),r2=!!(mask&8);
      const o1=accept(h,r1?a:null,q1),o2=accept(h,r2?a:null,q2);
      const x1=accept(a,e1?h:null,q1),x2=accept(a,e2?h:null,q2);
      const divergent=(o1&&x2)||(o2&&x1);
      two.view_pairs++;two.distinct_key_acceptance+=+divergent;
      two.disagreement_on_competitor+=+(x1!==x2);
      if(q1===q2){
        two.common_cutoff_pairs++;two.common_cutoff_distinct_key_acceptance+=+divergent;
        if(q1<=c)eq(divergent,false,'safe common cutoff');
        if(q1>=a&&e1!==e2)eq(x1!==x2,true,'evidence partition');
      }
    }
  }
  const pairs={ordered_interval_pairs:0,feasible_common_cutoff:0,infeasible_common_cutoff:0,
    common_cutoff_view_cases:0,common_cutoff_safe_live:0,distinct_cutoff_view_cases:0,
    distinct_cutoff_safe_live:0,oracle_per_output_checks:0};
  for(const i of intervals)for(const j of intervals){
    const roots=[i,j],hmax=Math.max(i.h,j.h),cmin=Math.min(i.c,j.c);let found=false;
    pairs.ordered_interval_pairs++;
    // Earliest feasible rival anchor tests universal safety over all later anchors.
    for(let q1=0;q1<=H;q1++)for(let q2=0;q2<=H;q2++){
      const qs=[q1,q2];
      for(let mask=0;mask<16;mask++){
        const safe=qs.every((q,v)=>roots.every((r,k)=>
          !accept(r.c+1,(mask&(1<<(2*v+k)))?r.h:null,q)));
        const live=qs.every(q=>roots.every(r=>accept(r.h,null,q)));
        const predicted=qs.every((q,v)=>roots.every((r,k)=>
          r.h<=q&&(q<=r.c||!!(mask&(1<<(2*v+k))))));
        eq(safe&&live,predicted,'two-root two-view exact criterion');
        pairs.distinct_cutoff_view_cases++;pairs.distinct_cutoff_safe_live+=+(safe&&live);
        if(q1===q2){
          pairs.common_cutoff_view_cases++;pairs.common_cutoff_safe_live+=+(safe&&live);
          if(mask===0){eq(safe&&live,q1>=hmax&&q1<=cmin,'common-cutoff interval');found ||= safe&&live;}
        }
      }
    }
    eq(found,hmax<=cmin,'common-cutoff existence');
    pairs.feasible_common_cutoff+=+found;pairs.infeasible_common_cutoff+=+!found;
    // Ex-post oracle, not a method to learn compromise times.
    for(const r of roots){
      eq(accept(r.h,null,r.h),true,'oracle per-output honest live');
      eq(accept(r.c+1,null,r.h),false,'oracle per-output safety');
      pairs.oracle_per_output_checks++;
    }
  }
  const witness={roots:[{h:1,c:2,earliest_competing_anchor:3},{h:4,c:5,earliest_competing_anchor:6}],
    common_cutoff_interval:[4,2],
    at_cutoff_4:{honest_root_A:standing(1,null,4),honest_root_B:standing(4,null,4),
      competing_A_without_honest_evidence:standing(3,null,4),competing_A_with_honest_evidence:standing(3,1,4)},
    at_cutoff_2:{honest_root_A:standing(1,null,2),honest_root_B:standing(4,null,2)}};
  eq(witness.at_cutoff_4.competing_A_without_honest_evidence,'standing','witness incomplete');
  eq(witness.at_cutoff_4.competing_A_with_honest_evidence,'superseded','witness informed');
  eq(witness.at_cutoff_2.honest_root_B,'after-cutoff','witness late registration');
  // Identical observable record; different provenance. Neither label is visible to the verifier.
  const observations={anchor:4,cutoff:5,signature_valid:true,settled:true};
  const worlds=[{...observations,provenance:'owner'},{...observations,provenance:'compromised key'}];
  const verdict=w=>accept(w.anchor,null,w.cutoff);
  eq(verdict(worlds[0]),verdict(worlds[1]),'provenance indistinguishable');
  // Per-sender fanout coverage loss; no assertion of Bitcoin inflation.
  function alloc(v,t){return v.map(x=>{const n=Math.min(x,Math.max(0,t));t-=n;return n})}
  const outputValues=[100,100],sender1=alloc(outputValues,100),sender2=alloc(outputValues,100);
  const independentUnion=outputValues.map((v,k)=>Math.min(v,sender1[k]+sender2[k])),joint=alloc(outputValues,200);
  eq(independentUnion.join(','),'100,0','independent fanout coverage');
  eq(joint.join(','),'100,100','joint fanout coverage');
  const sizes=[];
  for(const [algorithm,bytes] of [['SLH-DSA-SHA2-128f',17088],['SLH-DSA-SHA2-128s',7856],['ML-DSA-65',3309]])
    for(const links of [0,1,8,32,64,128,1024])
      sizes.push({algorithm,links,signature_count:links+1,raw_signature_bytes:(links+1)*bytes,
        base64url_signature_chars:(links+1)*Math.ceil(4*bytes/3)});
  return {scope:{max_height:H,intervals:intervals.length,real_keys:false,real_utxos:false,
    note:'Exhaustive only in declared abstraction; exact criterion proved in REPORT.md.'},
    single,two,pairs,witness,provenance_observation:observations,
    multisender:{outputValues,sender1,sender2,independentUnion,joint},sizes,assertions_passed:checks};
}

console.log(JSON.stringify(run(), null, 2));
