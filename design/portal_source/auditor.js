// NEXUS Auditor portal prototype. Fixed demo data and fake hash values. Rules come from SECURITY_ARCHITECTURE.md (audit integrity).
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ANCHOR_N=4806;                                  // last event covered by a signed anchor
const EV=[
 {n:4801,t:'21:55',who:'Release job',what:'Release 4.18 deployed',key:1,kind:'System'},
 {n:4802,t:'22:02',who:'Monitor',what:'Alert: both connection pools full',kind:'System'},
 {n:4803,t:'22:05',who:'Arjun Das',what:'Incident INC-0143 opened',key:1,kind:'Person'},
 {n:4804,t:'22:06',who:'Supervisor agent',what:'Routed to IT agent',kind:'Agent'},
 {n:4805,t:'22:07',who:'IT agent',what:'Read connection pool log',key:1,kind:'Agent'},
 {n:4806,t:'22:07',who:'IT agent',what:'Read runbook 4.2',key:1,kind:'Agent'},
 {n:4807,t:'22:09',who:'IT agent',what:'Recommended restart, citing 2 sources',kind:'Agent'},
 {n:4808,t:'22:10',who:'Priya Nair',what:'Opened the recommendation',kind:'Person'},
 {n:4809,t:'22:10',who:'Priya Nair',what:'Approval requested: restart',key:1,kind:'Person'},
 {n:4810,t:'22:14',who:'Rohan Mehta',what:'Opened the request',kind:'Person'},
 {n:4811,t:'22:15',who:'Rohan Mehta',what:'Approved restart',key:1,kind:'Person'},
 {n:4812,t:'22:15',who:'Worker',what:'Restart started (simulated)',key:1,kind:'System'}];
const FP='9C41 7AD0 22F8 B65E';
const hx=(n,s)=>{let x=(n*2654435761+s*40503)>>>0,o=[];for(let i=0;i<2;i++){x=(Math.imul(x,1664525)+1013904223)>>>0;o.push(x.toString(16).toUpperCase().padStart(8,'0'))}return o.join(' ')};
const S0=()=>({q:'INC-0143',who:'Anyone',proof:'Any',all:false,open:null,v:'ok',cm:16,prog:0,exp:'4700',expState:'idle'});
let S=S0();
const hm=m=>String(Math.floor(m/60)+22).padStart(2,'0')+':'+String(m%60).padStart(2,'0');   // cm = minutes after 22:00
function proofOf(e){
 if(S.v==='unknown')return ['Not confirmed','p-gry'];
 if(S.v==='broken'){if(e.n<4803)return ['✓ Anchored','p-grn'];if(e.n===4803)return ['× Does not match','p-red'];return ['Not proven','p-gry']}
 return e.n<=ANCHOR_N?['✓ Anchored','p-grn']:['● Not yet anchored','p-amb']}
function visible(){
 const q=S.q.trim().toLowerCase();
 let l=EV.filter(e=>(!q||[String(e.n),e.who,e.what,'inc-0143'].some(x=>x.toLowerCase().includes(q)))&&(S.who==='Anyone'||e.who===S.who)&&(S.proof==='Any'||proofOf(e)[0].replace(/^[✓×●]\s/,'')===S.proof));
 const collapse=!S.all&&S.who==='Anyone'&&S.proof==='Any'&&(!q||/^inc-\d+$/.test(q));
 return {all:l,shown:collapse?l.filter(e=>e.key):l,collapse}}
function rows(){const v=visible();
 if(!v.shown.length)return `<tr><td colspan="5" style="height:80px;color:var(--mute)">No events match. Clear a filter to see more.</td></tr>`;
 return v.shown.map(e=>{const [pt,pc]=proofOf(e),o=S.open===e.n;
  return `<tr class="${o?'sel':''}" data-a="open" data-n="${e.n}"><td><button class="rowbtn mono" data-a="open" data-n="${e.n}" aria-expanded="${o}">${e.n}</button></td><td class="mono">${e.t}</td><td>${esc(e.who)}</td><td>${esc(e.what)}</td><td><span class="pill ${pc}">${pt}</span></td></tr>`
  +(o?`<tr class="det"><td colspan="5"><div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px 24px;font-size:14px"><div><span class="sub">Event hash</span><br><span class="mono">${hx(e.n,1)}</span></div><div><span class="sub">Previous event hash</span><br><span class="mono">${hx(e.n-1,1)}</span></div><div><span class="sub">Written by</span><br>${e.kind}, signed with key k1</div></div><div class="sub" style="font-size:13px;margin-top:8px">Example values in this prototype. Log text is stored and shown as data; it is never followed as an instruction.</div></td></tr>`:'')}).join('')}
function foot(){const v=visible();
 const note=v.collapse?`Showing ${v.shown.length} of ${v.all.length} events for INC-0143.`:`Showing ${v.shown.length} of ${v.all.length} matching events.`;
 const tog=v.collapse?`<button class="link" data-a="all">Show all ${v.all.length}</button>`:(S.all&&S.who==='Anyone'&&S.proof==='Any'?`<button class="link" data-a="fewer">Show fewer</button>`:'');
 return `<div class="foot"><div><p>${note}</p><p>Names are replaced by a placeholder if a person asks to be erased. The sequence stays intact.</p></div>${tog}</div>`}

function status(){
 if(S.v==='checking')return `<div class="card-d chk" role="status"><span class="ic">…</span><div><b>Checking every event</b><span class="m">Recomputing the chain and comparing with the anchors.</span><div class="bar"><i id="prog" style="width:${S.prog*100}%"></i></div></div></div>`;
 if(S.v==='broken')return `<div class="card-d bad" role="alert"><span class="ic">×</span><div><b>Check failed</b><span class="m">Event 4803 does not match the events around it. Events after it are not proven.</span></div></div>`;
 if(S.v==='unknown')return `<div class="card-d unk" role="alert"><span class="ic">?</span><div><b>Cannot confirm</b><span class="m">The independent anchor store could not be reached. Nothing is marked as verified.</span></div></div>`;
 return `<div class="card-d ok"><span class="ic">✓</span><div><b>Chain verified</b><span class="m">No missing, changed or reordered events</span></div></div>`}
function panel(){const sub=S.v==='ok'?`Last full check today at ${hm(S.cm)}.`:S.v==='checking'?'Check running.':S.v==='broken'?`Last check failed at ${hm(S.cm)}.`:`Last check could not finish at ${hm(S.cm)}.`;
 const rest=S.v==='broken'?[['Anchored to','Event 4806, signed at 22:08. Events 4801 and 4802 still match it.'],['What happened','NEXUS has raised this as the most serious incident level and alerted the platform owner.'],['You can','Read and export. You cannot change or repair anything.']]
  :[['Anchored to','Event 4806, signed at 22:08'],['Not yet',`<span class="warn">6 events after 4806. They are checked internally but have no outside proof yet.</span>`],['Next anchor','About 23:08, then hourly'],['Key to trust',`<span class="mono">${FP}</span>`]];
 const busy=S.v==='checking';
 const ex=S.expState==='working'?`<div class="note n-blue" role="status">Checking the chain, then preparing the export…</div>`:S.expState==='ready'?`<div class="note n-grn" role="status"><b>Export ready.</b> Prototype: no file is made. A real export holds events ${S.exp} to 4806, the hash before them, and the anchors that cover them.</div>`:S.expState==='blocked'?`<div class="note n-red" role="alert"><b>Export not prepared.</b> The check that runs before every export did not pass.</div>`:'';
 return `<h2>Can this be trusted?</h2><p class="sub">${sub}</p>${status()}<dl class="kv">${rest.map(([a,b])=>`<dt>${a}</dt><dd>${b}</dd>`).join('')}</dl>
 ${S.v!=='broken'?`<p class="cap-d">Compare this fingerprint with the one published outside NEXUS. Do not trust a key only because it arrives inside the export.</p>`:''}
 <label class="lb" for="exp" style="display:block;font-weight:600;margin:22px 0 6px">Export range</label><select id="exp" class="field"><option value="4700" ${S.exp==='4700'?'selected':''}>Events 4700 to 4806, continuous</option><option value="4500" ${S.exp==='4500'?'selected':''}>Events 4500 to 4806, continuous</option></select>
 <p class="cap-d">Exports end at an anchor and cannot skip events. Events hidden in the list are still included.</p>
 <div style="margin-top:16px"><button class="btn pri" data-a="export" aria-disabled="${busy||S.expState==='working'}">Export with verification file</button><button class="btn" data-a="check" aria-disabled="${busy}">Run a new check</button></div>${ex}`}
function demo(){return `<div class="demo" role="group" aria-label="Prototype controls"><span>Prototype only</span><button data-a="sim-bad">Simulate: an event was changed</button><button data-a="sim-unk">Simulate: anchor store unreachable</button><button data-a="reset">Start over</button></div>`}

function render(){
 const people=['Anyone',...[...new Set(EV.map(e=>e.who))]];
 $('#app').innerHTML=`<div class="top"><div class="logo"><i>N</i>NEXUS</div><div class="portal">Audit</div><nav class="tabs" aria-label="Audit sections"><button class="tab on" aria-current="page">Record</button><button class="tab" aria-disabled="true" title="Not built in this prototype">Verification</button></nav><div class="sp"></div><span class="sim">Simulated environment</span><span class="me">Sana Kulkarni, Auditor</span></div>
 <div class="split"><main class="lpane"><div class="head"><div><h1>The record</h1><div class="sub" style="margin-top:4px">Read only. Every event in Acme Technologies, in order.</div></div></div>
 <div class="filters"><div style="flex:2"><label for="q">Search</label><input id="q" class="field" value="${esc(S.q)}" placeholder="Number, person or words" autocomplete="off"></div><div><label for="who">Person</label><select id="who" class="field">${people.map(p=>`<option ${p===S.who?'selected':''}>${esc(p)}</option>`).join('')}</select></div><div><label for="pf">Proof</label><select id="pf" class="field">${['Any','Anchored','Not yet anchored','Does not match','Not proven','Not confirmed'].map(p=>`<option ${p===S.proof?'selected':''}>${p}</option>`).join('')}</select></div></div>
 <table class="tbl"><thead><tr><th style="width:90px">Number</th><th style="width:80px">Time</th><th style="width:180px">Who</th><th>What happened</th><th style="width:190px">Proof</th></tr></thead><tbody id="rows">${rows()}</tbody></table><div id="foot">${foot()}</div></main>
 <aside class="rpane" id="side" aria-label="Verification panel" aria-live="polite">${panel()}</aside></div>${demo()}`}
function refresh(){$('#rows').innerHTML=rows();$('#foot').innerHTML=foot()}
let iv=null;
function runCheck(after,then){clearInterval(iv);S.v='checking';S.prog=0;$('#side').innerHTML=panel();
 iv=setInterval(()=>{S.prog=Math.min(1,S.prog+.06);const el=$('#prog');if(el)el.style.width=S.prog*100+'%';
  if(S.prog>=1){clearInterval(iv);S.cm+=2;S.v=after;render();if(then)then()}},60)}
document.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b)return;const a=b.dataset.a;
 if(b.getAttribute('aria-disabled')==='true')return;
 if(a==='open'){const n=+b.dataset.n;S.open=S.open===n?null:n;const x=b.dataset.n;render();const f=document.querySelector(`.rowbtn[data-n="${x}"]`);if(f)f.focus();return}
 if(a==='all'){S.all=true;render();return}if(a==='fewer'){S.all=false;render();return}
 if(a==='check'){S.expState='idle';runCheck(S.v==='broken'?'broken':'ok');return}
 if(a==='export'){S.expState='working';$('#side').innerHTML=panel();const keep=S.v;
  setTimeout(()=>{S.expState=keep==='ok'?'ready':'blocked';$('#side').innerHTML=panel()},1100);return}
 if(a==='sim-bad'){S.v='broken';S.cm+=1;S.expState='idle'}
 if(a==='sim-unk'){S.v='unknown';S.cm+=1;S.expState='idle'}
 if(a==='reset'){clearInterval(iv);S=S0()}
 render()});
document.addEventListener('input',e=>{if(e.target.id==='q'){S.q=e.target.value;refresh()}});
document.addEventListener('change',e=>{const id=e.target.id;
 if(id==='who'){S.who=e.target.value;refresh();$('#side').innerHTML=panel()}
 if(id==='pf'){S.proof=e.target.value;refresh()}
 if(id==='exp'){S.exp=e.target.value;S.expState='idle';$('#side').innerHTML=panel();$('#exp').focus()}});
render();
