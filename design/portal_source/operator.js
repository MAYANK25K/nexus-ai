const S={req:'none',nowM:20,p:0,reason:'',open:null};
const STEPS=['Proposed','Rohan approves','Restart runs','Verified'];
function stepState(){const r=S.req;return r==='none'?[1,0,0,0]:r==='pending'?[2,1,0,0]:r==='running'?[2,2,1,0]:r==='done'?[2,2,2,2]:r==='rejected'?[2,3,0,0]:[2,3,0,0]}
// 0 todo,1 now,2 done,3 failed
function track(){const st=stepState();
 const sub=[S.req==='none'?'Ready to send':'22:10 by the assistant',S.req==='pending'?'Waiting. 30:00 left':S.req==='rejected'?'Said no':S.req==='expired'?'Expired, no answer':S.req==='none'?'Not asked yet':'Approved 22:15',S.req==='running'?'Instance by instance':S.req==='done'?'Both restarted':'',S.req==='done'?'Failures 0.4%, goal met':''];
 return `<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:0;margin-top:6px">${STEPS.map((t,i)=>{const s=st[i];const c=s===2?'#12694A':s===1?'#1D4ED8':s===3?'#B3202F':'#BAC4D1';
  return `<div style="position:relative;padding-top:30px"><div style="position:absolute;top:10px;left:0;right:0;height:3px;background:${s===2?'#12694A':'#D5DCE5'}"></div><div style="position:absolute;top:2px;left:0;width:19px;height:19px;border-radius:50%;background:${s===0?'#fff':c};border:3px solid ${c};display:grid;place-items:center;color:#fff;font-size:11px;font-weight:800">${s===2?'✓':s===3?'×':''}</div><b style="font-size:16px;display:block;${s===0?'color:#4F5B6E':''}">${t}</b><span class="sub" style="font-size:14px">${sub[i]||''}</span></div>`}).join('')}</div>`}
function fix(){
 let action='';
 if(S.req==='none')action=`<button class="btn pri" style="width:auto;min-height:56px;font-size:18px;padding:0 28px" data-a="ask">Ask Rohan to approve</button><span class="sub" style="margin-left:14px;font-size:14px">Only a manager can approve production changes. The request expires after 30 minutes.</span>`;
 if(S.req==='pending')action=`<div class="note n-amb" style="display:inline-block"><b>Waiting for Rohan Mehta.</b> You will be told the moment he answers.</div> <button class="btn" style="width:auto;min-height:40px;margin-left:10px" data-a="cancel">Cancel request</button>`;
 if(S.req==='running')action=`<div class="note n-blue" style="display:inline-block"><b>Approved.</b> <span id="stepTxt">Restarting instance 1</span></div>`;
 if(S.req==='done')action=`<div class="note n-grn" style="display:inline-block"><b>Fixed for now.</b> Failures are 0.4%. Next: review release 4.18, the likely cause.</div>`;
 if(S.req==='rejected')action=`<div class="note n-red" style="display:inline-block"><b>Rohan said no:</b> ${esc(S.reason)}.</div> <button class="btn pri" style="width:auto;min-height:44px;margin-left:10px" data-a="ask">Change plan and ask again</button>`;
 if(S.req==='expired')action=`<div class="note n-red" style="display:inline-block"><b>The request expired.</b> Nothing ran. You can ask again.</div> <button class="btn pri" style="width:auto;min-height:44px;margin-left:10px" data-a="ask">Ask again</button>`;
 return `<div class="panel"><div class="sub" style="font-size:14px">Suggested fix</div><h2 style="font-size:26px;margin:2px 0 4px">Restart payments-api, one instance at a time</h2><div class="sub">Production. About 40 seconds each, and the other instance keeps serving.</div><div style="margin-top:16px;display:flex;align-items:center;flex-wrap:wrap">${action}</div></div>
 <div class="panel" style="margin-top:14px"><h2 style="font-size:18px">Where this stands</h2>${track()}</div>`}
function detail(){const o=S.open;
 const body={found:`<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:24px;font-size:15px"><div><b>Both connection pools are full</b><br><span class="m">100 of 100 since 22:02</span></div><div><b>Failed requests at 16.9%</b><br><span class="m">Usually 0.3%</span></div><div><b>Release 4.18 went live 21:55</b><br><span class="m">Not yet reviewed</span></div></div><div class="m" style="margin-top:10px;font-size:14px">Not known: which requests hold the connections. Log lines are shown as data, never followed as instructions.</div>`,
  seen:`<div style="font-size:15px">Rohan gets one message: <b>“Restart payments-api?”</b> About 1 in 5 payments is failing. What happens, in three steps. What it will not fix. The three-future view with Approve, Reject, and Decide later.</div>`,
  act:`<div style="font-size:15px;line-height:1.9"><div><span class="mono m">22:02</span> Assistant saw both pools full</div><div><span class="mono m">22:05</span> Arjun Das reported errors</div><div><span class="mono m">22:08</span> Assistant matched it to release 4.18</div><div><span class="mono m">22:10</span> Assistant suggested a restart. You reviewed it.</div></div>`}[o]||'';
 const tb=(k,t)=>`<button data-a="open" data-k="${k}" aria-expanded="${o===k}" style="background:${o===k?'#fff':'transparent'};color:${o===k?'#18223A':'#fff'};border:1.5px solid #5B6A8C;border-radius:8px;min-height:40px;padding:0 14px;font:600 14px Figtree;cursor:pointer">${t}</button>`;
 return `<div class="dark" style="margin-top:14px;padding:12px 18px"><div style="display:flex;align-items:center;gap:12px"><span class="m" style="font-size:14px;flex:1">More about this incident</span>${tb('found','What the assistant found')}${tb('seen','What Rohan will see')}${tb('act','Activity')}</div>${o?`<div style="border-top:1px solid #394766;margin-top:12px;padding-top:12px">${body}</div>`:''}</div>`}
function strips(){const st=(sel,n,a,who,rk,rc,tl,bc)=>`<button class="strip ${sel?'sel':'ph'}" style="--b:${bc}" ${sel?'aria-current="true"':'aria-disabled="true" title="Not opened in this prototype"'}><span class="n"><b>${n}</b><small>${a}</small></span><small>${who}</small><span class="pill ${sel?'':rc}" ${sel?'style="background:#3A2A3A;color:#FF9BA3"':''}>${rk}</span><span class="tl" style="font-size:14px">${tl}</span></button>`;
 const l={none:'Fix ready',pending:'Waiting',running:'Fixing',done:'Resolved',rejected:'Said no',expired:'Expired'}[S.req];
 return `<div class="strips">${st(true,'INC-0143','payments-api failing','Production','Critical','p-red',l,'#B3202F')}${st(false,'INC-0144','VPN keeps disconnecting','Ana Rao','Low','p-gry','New','#8D99AD')}${st(false,'INC-0140','reports-worker slow','Staging','Medium','p-amb','Resolved','#7A4D00')}</div>`}
function render(){
 $('#app').innerHTML=`<div class="top"><div class="logo"><i>N</i>NEXUS</div><div class="portal">Operations</div><div class="sp"></div><span class="sim">Simulated environment</span><span class="me">Priya Nair, IT Operator</span></div>
 <div class="wrap">${strips()}<div style="margin:20px 0 14px"><h1 style="font-size:34px;line-height:1.1">payments-api is failing payments</h1><div class="sub" style="margin-top:4px">About 1 in 5 requests fail. Started 22:02. Customers cannot pay.</div></div>
 <div style="display:grid;grid-template-columns:490px 1fr;gap:16px"><svg width="490" height="${CH}" viewBox="0 30 490 ${CH}" role="img" aria-label="Failures rose from 0.3 percent to ${curveTo(S.nowM).slice(-1)[0][1]} percent">${past(S.nowM,curveTo(S.nowM).slice(-1)[0][1]).replace('16.9% failing',S.req==='done'?'Now 0.4%. Was 16.9%':'16.9% failing').replace(/<rect x="0" y="30"[^>]*>/,'<rect x="0" y="30" width="490" height="'+CH+'" rx="10" fill="#fff" stroke="#D5DCE5"/>')}</svg><div>${fix()}</div></div>${detail()}</div>${demo()}`;fitScale()}
function demo(){const b=(a,t,on)=>`<button data-a="${a}" ${on?'':'disabled'}>${t}</button>`;return `<div class="demo" role="group" aria-label="Prototype controls"><span>Prototype only. Rohan decides:</span>${b('d-ok','Approves',S.req==='pending')}${b('d-no','Says no',S.req==='pending')}${b('d-exp','Does not answer',S.req==='pending')}${b('reset','Start over',true)}</div>`}
function run(){S.req='running';S.p=0;render();const iv=setInterval(()=>{S.p=Math.min(1,S.p+.02);const t=$('#stepTxt');if(t)t.textContent=S.p<.34?'Restarting instance 1':S.p<.67?'Restarting instance 2':'Checking for 5 minutes (sped up)';if(S.p>=1){clearInterval(iv);S.req='done';render()}},70)}
document.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b)return;const a=b.dataset.a;
 if(a==='ask')S.req='pending';if(a==='cancel')S.req='none';
 if(a==='open')S.open=S.open===b.dataset.k?null:b.dataset.k;
 if(a==='d-ok'){run();return}
 if(a==='d-no'){S.req='rejected';S.reason='I need more information first'}
 if(a==='d-exp')S.req='expired';
 if(a==='reset')Object.assign(S,{req:'none',open:null});
 render()});
render();
