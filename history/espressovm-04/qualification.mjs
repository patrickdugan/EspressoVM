// EspressoVM-04. Deterministic resource-evidence and abstract release-history audit.
import fs from "node:fs";
function run(frontier) {
  const require=(condition,message)=>{if(!condition)throw Error(message)};
  const keys=["exact_layout_and_resource_replay","script_selection_refinement","ordinary_joint_event_bound","exceptional_joint_event_bound","adaptive_history_bound","arrangement_cap_enforcement","fresh_domain_and_complete_egress","fixed_policy_route_coverage","disclosure_lifetime_budget"];
  const layout="synthetic-layout-v1", target="synthetic-policy-v1";
  function admit(evidence,l=layout,t=target){
    let unknown=false;
    for(const k of keys){
      const e=evidence[k];
      if(!e){unknown=true;continue}
      if(e.layout!==l||e.policy!==t||!["checked","failed","unknown"].includes(e.status))return "BLOCKED";
      if(e.status==="failed")return "BLOCKED";
      if(e.status==="unknown")unknown=true;
    }
    return unknown?"UNVERIFIED":"CONDITIONAL_CLASSICAL_GATE";
  }
  const matrix={BLOCKED:0,UNVERIFIED:0,CONDITIONAL_CLASSICAL_GATE:0};
  const vals=["checked","failed","unknown"];
  for(let i=0;i<3**keys.length;i++){
    let j=i, e={}, statuses=[];
    for(const k of keys){const status=vals[j%3];j=Math.floor(j/3);e[k]={status,layout,policy:target};statuses.push(status)}
    const expected=statuses.includes("failed")?"BLOCKED":statuses.includes("unknown")?"UNVERIFIED":"CONDITIONAL_CLASSICAL_GATE";
    const got=admit(e);require(got===expected,"gate lattice mismatch");matrix[got]++;
  }
  const full=Object.fromEntries(keys.map(k=>[k,{status:"checked",layout,policy:target}]));
  let scopeChecks=0;
  for(const k of keys){
    require(admit({...full,[k]:{...full[k],layout:"other"}})==="BLOCKED","layout mismatch");scopeChecks++;
    require(admit({...full,[k]:{...full[k],policy:"other"}})==="BLOCKED","policy mismatch");scopeChecks++;
    const reduced={...full};delete reduced[k];require(admit(reduced)==="UNVERIFIED","missing evidence");scopeChecks++;
  }
  const groups=frontier.envelope.filter(x=>x.shape.startsWith("tags_"));
  const grouped=groups.reduce((sum,x)=>sum+x.feasible_count,0);
  require(frontier.resource_feasible===616&&grouped===338,"frontier scope changed");
  const actual={UNVERIFIED:grouped,CONDITIONAL_CLASSICAL_GATE:0};
  require(admit({})==="UNVERIFIED","empty evidence admitted");
  // One globally authoritative, append-only synthetic registry. No crypto,
  // signing, transaction bytes, networking or real identities are used.
  const blank=()=>({intent:0,possible:0,permits:0,quarantine:false});
  const initial=()=>[blank(),blank()];
  const events=[];
  for(let p=0;p<2;p++){
    for(let d=1;d<=2;d++){
      for(const k of ["reserve","release"]){
        for(const fresh of [true,false])events.push({p,d,k,fresh});
      }
      events.push({p,d,k:"observe",fresh:true});
    }
    for(const k of ["confirm","reorg","abort","restart"])events.push({p,d:0,k,fresh:true});
  }
  function step(state,event){
    const old=state[event.p], next={...old};
    let allowed=false;
    const bit=event.d===1?1:2;
    if(event.k==="reserve"){
      if(event.fresh&&!old.quarantine&&(old.intent===0||old.intent===event.d)){
        next.intent=event.d;allowed=true;
      }
    }else if(event.k==="release"){
      if(event.fresh&&!old.quarantine&&old.intent===event.d){
        // Count possible egress at grant time, before confirmation.
        next.possible|=bit;next.permits|=bit;allowed=true;
      }
    }else if(event.k==="observe"){
      next.possible|=bit;
      if(old.intent!==event.d)next.quarantine=true;
      allowed=true;
    }else if(["confirm","reorg","abort","restart"].includes(event.k)){
      // Chain and process status never erase durable exposure history.
      allowed=true;
    }else throw Error("unknown event");
    const out=state.map((s,i)=>i===event.p?next:s);
    return {state:out,allowed};
  }
  const encode=s=>JSON.stringify(s);
  const first=initial(), seen=new Set([encode(first)]), queue=[first];
  let transitions=0, releaseGrants=0, releaseDenials=0, externalConflictStates=0;
  for(let i=0;i<queue.length;i++){
    const s=queue[i];
    if(s.some(x=>x.possible===3))externalConflictStates++;
    for(const e of events){
      const r=step(s,e), old=s[e.p], n=r.state[e.p];
      transitions++;
      require(old.intent===0||n.intent===old.intent,"reservation changed");
      require((old.possible&n.possible)===old.possible,"exposure lost");
      require((old.permits&n.permits)===old.permits,"permit history lost");
      require(!old.quarantine||n.quarantine,"quarantine cleared");
      require(n.permits!==3,"multiple authorized fingerprints");
      require(n.possible!==3||n.quarantine,"unquarantined conflicting disclosure");
      require(encode(s[1-e.p])===encode(r.state[1-e.p]),"domain interference");
      if(e.k==="release"){
        if(r.allowed){releaseGrants++;require(e.fresh&&!old.quarantine&&old.intent===e.d,"invalid release")}
        else releaseDenials++;
      }
      if(["confirm","reorg","abort","restart"].includes(e.k))require(encode(s)===encode(r.state),"chain history reset");
      const id=encode(r.state);
      if(!seen.has(id)){seen.add(id);queue.push(r.state)}
    }
  }
  function apply(s,p,k,d=0,fresh=true){return step(s,{p,k,d,fresh})}
  const a=apply(initial(),0,"reserve",1).state;
  const released=apply(a,0,"release",1).state;
  let scenarios=0;
  require(apply(released,0,"release",1).allowed,"exact replay");scenarios++;
  require(!apply(released,0,"reserve",2).allowed,"alternate reservation");scenarios++;
  require(!apply(released,0,"release",2).allowed,"alternate release");scenarios++;
  require(!apply(a,0,"release",1,false).allowed,"stale authority");scenarios++;
  require(encode(apply(released,0,"reorg").state)===encode(released),"reorg");scenarios++;
  require(apply(released,1,"reserve",2).allowed,"independent domain");scenarios++;
  const conflict=apply(released,0,"observe",2).state;
  require(conflict[0].quarantine&&conflict[0].possible===3&&!apply(conflict,0,"release",1).allowed,"external conflict");scenarios++;
  // Expected negative control: an independent registry or rollback to a
  // pre-reservation state invalidates the common-authority premise.
  const separate=apply(initial(),0,"reserve",2).state;
  require(apply(separate,0,"release",2).allowed&&released[0].permits===1,"independent registry negative control");scenarios++;
  require(apply(initial(),0,"reserve",2).allowed,"pre-reservation snapshot negative control");scenarios++;
  return {
    schema:"espressovm04-v1",evidence_level:"synthetic-model",
    source_revision:"097e39ac009c872aecc2e0eab249c2e2d4cf3bed",
    upstream_revision:"3580b122962cca4089b92ae11cbd0ab1791682c5",
    prerequisites:keys,gate_assignments:3**keys.length,gate_counts:matrix,
    scope_regressions:scopeChecks,grouped_tag_resource_candidates:grouped,
    actual_candidate_admission:actual,
    registry:{domains:2,event_types:events.length,reachable_states:seen.size,transitions,release_grants:releaseGrants,release_denials:releaseDenials,external_conflict_states:externalConflictStates,invariant_violations:0,scenario_checks:scenarios},
    native_executions:0,cryptographic_bounds_derived:0,quantum_bounds_derived:0
  };
}
const frontier=JSON.parse(fs.readFileSync(new URL("../espressovm-03/receipt.json",import.meta.url),"utf8"));
console.log(JSON.stringify(run(frontier),null,2));
