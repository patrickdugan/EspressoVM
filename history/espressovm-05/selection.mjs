// EspressoVM-05: synthetic selection-to-stack comparison. No real signatures or transactions.
function run() {
  const require=(ok,msg)=>{if(!ok)throw Error(msg)};
  const layouts=[
    {id:"toy",n:5,h:3,schedule:"Allf",joins:"2",groups:[[1,0]],events:["T0","L0","L1","F2"]},
    {id:"tags8_422_n74",n:74,h:8,schedule:"AllBlCllllf",joins:"422",groups:[[6,1,0],[5,2],[4,3]],events:["T0","L0","L1","T1","L2","T2","L3","L4","L5","L6","F7"]},
    {id:"tags8_224_n74",n:74,h:8,schedule:"AlBllCllllf",joins:"224",groups:[[6,0],[2,1],[5,4,3]],events:["T0","L0","T1","L1","L2","T2","L3","L4","L5","L6","F7"]},
    {id:"tags9_424_n48",n:48,h:9,schedule:"AllBlClllllf",joins:"424",groups:[[7,1,0],[6,2],[5,4,3]],events:["T0","L0","L1","T1","L2","T2","L3","L4","L5","L6","L7","F8"]},
    {id:"tags9_424_n56",n:56,h:9,schedule:"AllBlClllllf",joins:"424",groups:[[7,1,0],[6,2],[5,4,3]],events:["T0","L0","L1","T1","L2","T2","L3","L4","L5","L6","L7","F8"]}
  ];
  // Reference semantics on ordered pool identities, independently of stack bytecode.
  function selection(l,w){
    const pool=Array.from({length:l.n},(_,i)=>i), openings=[],tags=[];
    let pending=0;
    for(const ev of l.events){
      const k=ev[0],p=Number(ev.slice(1));
      let rank;
      if(k==="T"){
        const a=l.groups[p].map(q=>w[q]);pending+=a.length;
        const v=l.joins[p]==="2"?Math.abs(a[0]-a[1]):l.joins[p]==="3"?a[0]+a[1]-a[2]:a[0]-a[1]+a[2];
        rank=v-pending;
      }else{
        if(k==="L")pending--;
        rank=w[p]-pending;
      }
      if(!Number.isInteger(rank)||rank<0||rank>=pool.length)return null;
      const id=pool.splice(rank,1)[0];
      if(k==="T")tags[p]=id;else openings[p]=id;
    }
    require(pending===0,"unbalanced reference");
    return {openings,tags};
  }
  const push=(v)=>["push",v];
  // Compiler for an abstract selection-only stack language. Fixed depths are
  // computed before running any vector. Symbols stand for distinct byte domains.
  function compile(l){
    const ops=[],below=l.groups.map((_,g)=>"t"+g);
    for(let p=l.h-1;p>=0;p--)below.push("o"+p,"i"+p);
    let pool=l.n,top=0;
    for(let i=l.n-1;i>=0;i--)ops.push(push("C"+i));
    function fetch(name,remove){
      const idx=below.indexOf(name);require(idx>=0,"unknown fixed slot");
      ops.push(push(top+pool+below.length-1-idx),[remove?"roll":"pick"]);
      if(remove)below.splice(idx,1);
    }
    for(const ev of l.events){
      const k=ev[0],p=Number(ev.slice(1));
      if(k==="T"){
        for(const q of l.groups[p]){fetch("i"+q,true);top++}
        if(l.joins[p]==="2")ops.push(["dup",2],["sub"],["abs"]);
        else ops.push(["dup",3],["sub"],[l.joins[p]==="3"?"add":"sub"]);
        top++;
        ops.push(["roll"]);pool--;
        fetch("t"+p,true);ops.push(["taghash"],["eq"]);top--;
      }else{
        if(k==="F"){fetch("i"+p,true);top++}
        ops.push(["roll"]);pool--;
        fetch("o"+p,false);ops.push(["openhash"],["eq"]);top--;
      }
    }
    require(top===0&&below.length===l.h&&pool===l.n-l.h-l.groups.length,"compiler final shape");
    for(let k=0;k<pool+l.h;k++)ops.push(["drop"]);
    ops.push(push(1));
    return ops;
  }
  // Separate interpreter: stack indexing is over the whole actual stack,
  // never restricted by the reference's pool range. Hashes are typed symbols.
  function execute(l,ops,w,o,t){
    const st=t.map(i=>"T"+i);
    for(let i=l.h-1;i>=0;i--)st.push("O"+o[i],w[i]);
    const pop=()=>{if(!st.length)throw Error("underflow");return st.pop()};
    const num=x=>{if(!Number.isInteger(x))throw Error("not number");return x};
    try{
      for(const [op,v] of ops){
        if(op==="push")st.push(v);
        else if(op==="roll"||op==="pick"){
          const i=num(pop());if(i<0||i>=st.length)return false;
          const j=st.length-1-i;st.push(op==="roll"?st.splice(j,1)[0]:st[j]);
        }else if(op==="dup"){
          if(st.length<v)return false;st.push(...st.slice(-v));
        }else if(op==="sub"||op==="add"){
          const b=num(pop()),a=num(pop());st.push(op==="sub"?a-b:a+b);
        }else if(op==="abs")st.push(Math.abs(num(pop())));
        else if(op==="taghash"||op==="openhash"){
          const x=pop(),prefix=op==="taghash"?"T":"O";
          if(typeof x!=="string"||!x.startsWith(prefix))return false;
          st.push("C"+x.slice(1));
        }else if(op==="eq"){if(pop()!==pop())return false}
        else if(op==="drop")pop();
        else throw Error("unknown abstract op");
      }
      return st.length===1&&st[0]===1;
    }catch(e){
      if(e.message==="underflow"||e.message==="not number")return false;
      throw e;
    }
  }
  let rng=20261209;
  function draw(n){rng=(Math.imul(rng,1664525)+1013904223)>>>0;return rng%n}
  const rows=[],vectors=[];
  for(const l of layouts){
    const ops=compile(l);
    const row={id:l.id,pool:l.n,positions:l.h,groups:l.groups.length,base_cases:0,mutation_cases:0,accepted:0,rejected:0,mismatches:0};
    function check(w,o,t,kind){
      const sel=selection(l,w);
      const want=sel!==null&&sel.openings.every((x,i)=>x===o[i])&&sel.tags.every((x,i)=>x===t[i]);
      const got=execute(l,ops,w,o,t);
      if(got!==want){row.mismatches++;throw Error("abstract refinement mismatch "+l.id)}
      row[kind==="base"?"base_cases":"mutation_cases"]++;
      row[want?"accepted":"rejected"]++;
      vectors.push({id:l.id,w:[...w],openings:[...o],tags:[...t],expected:want});
    }
    function base(w){
      const sel=selection(l,w);
      const o=sel?sel.openings:Array.from({length:l.h},(_,i)=>i);
      const t=sel?sel.tags:Array.from({length:l.groups.length},(_,i)=>l.h+i);
      check(w,o,t,"base");
      if(sel){
        const a=[...o];a[0]=(a[0]+1)%l.n;check(w,a,t,"mutation");
        const b=[...t];b[0]=(b[0]+1)%l.n;check(w,o,b,"mutation");
        const c=[...w];c[0]=-1;check(c,o,t,"mutation");
      }
    }
    if(l.id==="toy"){
      // Exhaustive declared integer domain -1..8 on all three positions.
      for(let a=-1;a<=8;a++)for(let b=-1;b<=8;b++)for(let c=-1;c<=8;c++)base([a,b,c]);
    }else{
      for(let j=0;j<512;j++){
        const w=Array(l.h).fill(0);
        let pool=l.n,pending=0;
        // Choose indices in the reference lookup range. Group join conditions
        // remain independently checked and can reject a draw.
        for(const ev of l.events){
          const k=ev[0],p=Number(ev.slice(1));
          if(k==="T"){pending+=l.groups[p].length;pool--}
          else{
            if(k==="L")pending--;
            w[p]=pending+draw(pool);pool--;
          }
        }
        base(w);
      }
    }
    require(row.accepted>0&&row.rejected>0,"missing control "+l.id);
    rows.push(row);
  }
  return {layouts,vectors,receipt:{schema:"espressovm05-v1",evidence_level:"synthetic typed selection-stack model",source_revision:"51e579ef4514b51b811fa8f4bb9d4d240189ea6f",upstream_revision:"3580b122962cca4089b92ae11cbd0ab1791682c5",seed:20261209,rows,totals:{layouts:rows.length,cases:vectors.length,accepted:rows.reduce((a,r)=>a+r.accepted,0),rejected:rows.reduce((a,r)=>a+r.rejected,0),mismatches:0},native_executions:0,cryptographic_bounds_derived:0,qualified_layouts:0}};
}
const result=run();
const vectors=process.argv[2]==="--vectors";
console.log(JSON.stringify(vectors?{layouts:result.layouts.map(({id,n,h,schedule,joins})=>({id,n,h,schedule,joins})),vectors:result.vectors}:result.receipt,null,2));
