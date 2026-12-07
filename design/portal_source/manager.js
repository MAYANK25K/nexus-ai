const S={stage:'decide',nowM:24,modal:null,ack:false,code:'',err:'',p:0,reason:'',open:null};
const OPENED_V=18.4;
const LT=k=>30+k*113,LH=104;
const Yk=k=>v=>LT(k)+LH-14-v*1.55;
const vNow=()=>curveTo(S.nowM).slice(-1)[0][1];
const left=()=>EXP-S.nowM;
function chart(){
 const nm=S.nowM,v0=vNow(),nx=tx(nm);let s=past(nm,v0);
 const dim=k=>((S.stage==='running'||S.stage==='done')&&k!==0)||(S.stage==='rejected'&&k!==1)?' opacity=".35"':'';
 // axis labels over the future
 s+=`<text x="${nx}" y="20" font-size="14" font-weight="800" text-anchor="middle" fill="#141C2B">Now ${hm(nm)}</text>`;
 for(const m of [30,40])s+=`<text x="${tx(m)}" y="20" font-size="13" text-anchor="middle" fill="#4F5B6E">${hm(m)}</text>`;
 s+=`<text x="${tx(EXP)}" y="20" font-size="13" font-weight="700" text-anchor="middle" fill="#7A4D00">Expires ${hm(EXP)}</text>`;
 const T=[['Approve now','Restart both instances, one at a time'],['Reject','Nothing runs. Priya sees your reason'],['Do nothing','Nothing runs. The request expires']];
 for(let k=0;k<3;k++){const sel=S.stage==='rejected'&&k===1;
  s+=`<g${dim(k)}><rect x="${nx}" y="${LT(k)}" width="${1118-nx}" height="${LH}" rx="10" fill="#fff" stroke="${sel?'#1D4ED8':'#D5DCE5'}" stroke-width="${sel?2.5:1}"/><line x1="${nx}" y1="${LT(k)+LH-14}" x2="${X1}" y2="${LT(k)+LH-14}" stroke="#D5DCE5"/><text x="${nx+18}" y="${LT(k)+28}" font-family="Red Hat Display" font-size="19" font-weight="800">${T[k][0]}</text><text x="${nx+18}" y="${LT(k)+47}" font-size="13" fill="#4F5B6E">${T[k][1]}</text></g>`}
 s+=`<line x1="${tx(EXP)}" y1="30" x2="${tx(EXP)}" y2="${30+CH}" stroke="#7A4D00" stroke-width="1.5" stroke-dasharray="5 4"/><line x1="${nx}" y1="26" x2="${nx}" y2="${30+CH}" stroke="#141C2B" stroke-width="2"/>`;
 const live=S.stage==='running'||S.stage==='done',Y0=Yk(0);
 s+=`<path d="${approveD(nm,v0,tx,Y0)}" fill="none" stroke="#12694A" stroke-width="3.2" ${live?'stroke-opacity=".3"':'stroke-dasharray="7 5"'}/><path d="M${tx(nm+6.8)} ${Y0(.8)-7}l7 7l-7 7l-7-7z" fill="#12694A"/>`;
 s+=`<text x="${tx(nm+8)}" y="${Y0(.8)-10}" font-size="14" font-weight="700">${S.stage==='done'?'Goal met: 0.4% for 5 minutes':'Goal: under 1% for 5 minutes'}</text>`;
 if(live)s+=`<path id="act" pathLength="1" d="${approveD(nm,v0,tx,Y0)}" fill="none" stroke="#12694A" stroke-width="4.5" stroke-dasharray="1" stroke-dashoffset="${S.stage==='done'?0:1-S.p}"/>`;
 const Y1=Yk(1),Y2=Yk(2);
 s+=`<g${dim(1)}><path d="M${nx} ${Y1(v0)} H${X1}" stroke="#B3202F" stroke-width="3.2" stroke-dasharray="7 5" fill="none"/><text x="${tx(nm+3)}" y="${Y1(v0)+22}" font-size="14" font-weight="600">Still failing</text></g>`;
 s+=`<g${dim(2)}><rect x="${tx(EXP)+1}" y="${LT(2)+1}" width="${1118-tx(EXP)-1}" height="${LH-2}" fill="#EEF1F5"/><path d="M${nx} ${Y2(v0)} H${tx(EXP)}" stroke="#B3202F" stroke-width="3.2" stroke-dasharray="7 5" fill="none"/><path d="M${tx(EXP)-6} ${Y2(v0)-6}l12 12m0-12l-12 12" stroke="#141C2B" stroke-width="2.4"/><text x="${tx(nm+3)}" y="${Y2(v0)+22}" font-size="14" font-weight="600">Still failing</text></g>`;
 if(S.stage==='rejected')s+=`<text x="${nx+18}" y="${LT(1)+LH-26}" font-size="14" font-weight="800" fill="#1D4ED8">You chose this</text>`;
 return `<svg width="1118" height="${30+CH+4}" viewBox="0 0 1118 ${30+CH+4}" role="img" aria-label="Failures rose from 0.3 percent to ${v0.toFixed(1)} percent. Three futures: approve, reject, or do nothing and the request expires at 22:40.">${s}</svg>`}
function buttons(){const bx=1134,pos=(k,h,inner)=>`<div style="position:absolute;left:${bx}px;top:${LT(k)+(LH-h)/2}px;width:258px">${inner}</div>`;let h='';
 if(S.stage==='decide'||S.stage==='later'){
  h+=pos(0,76,`<button class="btn pri" style="min-height:56px;font-size:18px" data-a="approve">Approve restart</button><div class="cap">Needs your sign-in code</div>`);
  h+=pos(1,48,`<button class="btn dang" data-a="reject">Reject or ask</button>`);
  h+=pos(2,76,S.stage==='later'?`<div class="note n-amb" style="padding:6px 10px;font-size:14px">Saved for later</div><button class="btn" style="margin-top:6px;min-height:36px" data-a="undolater">Decide now</button>`:`<button class="btn" data-a="later">Decide later</button><div class="cap">Stays in your queue</div>`)}
 if(S.stage==='running')h+=pos(0,70,`<div class="note n-blue"><b>Approved. Running</b><br><span id="stepTxt">Restarting instance 1</span></div>`);
 if(S.stage==='done')h+=pos(0,70,`<div class="note n-grn"><b>Promise kept</b><br>18.4% to 0.4%. Logged.</div>`);
 if(S.stage==='rejected')h+=pos(1,70,`<div class="note n-blue"><b>Sent to Priya</b><br>${esc(S.reason)}</div>`);
 return h}
function strips(){const lt=left();
 const st=(sel,n,a,who,rk,rc,tl,fr,bc)=>`<button class="strip ${sel?'sel':'ph'}" style="--b:${bc}" ${sel?'aria-current="true"':'aria-disabled="true" title="Not opened in this prototype"'}><span class="n"><b>${n}</b><small>${a}</small></span><small>${who}</small><span class="pill ${sel?'':rc}" ${sel?'style="background:#3A2A3A;color:#FF9BA3"':''}>${rk}</span><span class="tl">${tl}<span class="bar"><i style="width:${fr}%"></i></span></span></button>`;
 return `<div class="strips">${st(true,'payments-api','Restart both instances','Priya Nair','High','p-red',S.stage==='decide'||S.stage==='later'?lt+' min':'Answered',lt/30*100,'#B3202F')}${st(false,'INC-0142','Escalate to L3','Sam Verma','High','p-red','28 min',93,'#B3202F')}${st(false,'reports-worker','Restart one instance','Priya Nair','Medium','p-amb','3 h 10',80,'#7A4D00')}</div>`}
function head(){const v0=vNow();
 const T={decide:['Restart payments-api?','Priya Nair asked at 22:10. About 1 in 5 payments is failing, and it was 3 in 1,000 before 22:02.'],later:['Restart payments-api?','Still waiting for your decision.'],running:['Restarting payments-api','You approved this at '+hm(S.nowM)+'. It cannot be edited now.'],done:['Payments are recovering','Failures are down to 0.4%, as promised. Priya is asked to review release 4.18.'],rejected:['You said no','Priya has been told. She can change the plan and ask again.']}[S.stage];
 const drift=v0!==OPENED_V&&S.stage==='decide'?`<div class="note n-amb" style="margin-top:8px;display:inline-block"><b>Changed since you opened this page:</b> failures are now ${v0.toFixed(1)}%, were ${OPENED_V}%. ${left()} minutes left.</div>`:'';
 return `<div style="margin:20px 0 14px"><h1 style="font-size:34px;line-height:1.1">${T[0]}</h1><div class="sub" style="margin-top:4px">${T[1]}</div>${drift}</div>`}
function detail(){const v0=vNow();const o=S.open;
 const body={why:`<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:24px;font-size:15px"><div><b>Both connection pools are full</b><br><span class="m">100 of 100 in use since 22:02 (source 2)</span></div><div><b>Failed requests at ${v0.toFixed(1)}%</b><br><span class="m">Usually 0.3% (source 1)</span></div><div><b>Release 4.18 went live at 21:55</b><br><span class="m">Seven minutes before the pools filled (source 3)</span></div></div>`,
  unk:`<div style="display:grid;grid-template-columns:1fr 1fr;gap:24px;font-size:15px"><div><span class="m">Not known</span><br>Which requests hold the connections.</div><div><span class="m">Wrong if</span><br>The pools fill again within 5 minutes of the restart.</div></div>`,
  chk:`<ul class="ck" style="columns:3"><li>You did not request this</li><li>You may approve production</li><li>Action matches the proposal</li><li>Inside the maintenance window</li><li>Request has not expired</li><li>No other restart is running</li></ul>`}[o]||'';
 const tb=(k,t)=>`<button data-a="open" data-k="${k}" aria-expanded="${o===k}" style="background:${o===k?'#fff':'transparent'};color:${o===k?'#18223A':'#fff'};border:1.5px solid #5B6A8C;border-radius:8px;min-height:40px;padding:0 14px;font:600 14px Figtree;cursor:pointer">${t}</button>`;
 return `<div class="dark" style="margin-top:14px;padding:12px 18px"><div style="display:flex;align-items:center;gap:16px"><span class="m" style="font-size:14px">Exact action</span><span class="mono" style="font-size:13px;flex:1">restart_service v2 · payments-api · production, rolling</span>${tb('why','Why we think so')}${tb('unk','What we do not know')}${tb('chk','6 checks passed')}</div>${o?`<div style="border-top:1px solid #394766;margin-top:12px;padding-top:12px">${body}</div>`:''}</div>`}
function modal(){
 if(S.modal==='approve')return `<div class="modalbg"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="mt"><h2 id="mt">Approve this restart?</h2><div class="sub">It cannot be edited after you confirm.</div>
 <div class="box"><div class="mono" style="line-height:1.7">restart_service v2 &nbsp;payments-api<br>production, rolling</div><div class="mono" style="color:var(--dm);font-size:12px;margin-top:6px">Locked to ${HASH1}<br>${HASH2}</div></div>
 <label class="chk"><input type="checkbox" id="ack" ${S.ack?'checked':''}><span>I understand this restores service for now and does not fix the leak in release 4.18.</span></label>
 <label for="code" class="sub" style="display:block;margin-top:14px">Your 6-digit sign-in code (demo: any 6 digits)</label><input id="code" class="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" value="${esc(S.code)}">
 <div class="err" id="err" role="alert">${S.err}</div>
 <div class="mbtns"><button class="btn" data-a="close">Go back</button><button id="go" class="btn pri" data-a="confirm" aria-disabled="${!(S.ack&&/^\d{6}$/.test(S.code))}">Approve and run</button></div></div></div>`;
 if(S.modal==='reject')return `<div class="modalbg"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="mt"><h2 id="mt">Why not?</h2><div class="sub">Priya sees your answer straight away.</div>${['Not now, wait for the maintenance window','I need more information first','I do not think a restart will help'].map((r,i)=>`<label class="opt"><input type="radio" name="r" value="${r}" ${i==0?'checked':''}>${r}</label>`).join('')}<div class="mbtns"><button class="btn" data-a="close">Go back</button><button class="btn dang" data-a="sendreject">Send answer</button></div></div></div>`;return''}
function demo(){return `<div class="demo" role="group" aria-label="Prototype controls"><span>Prototype only</span><button data-a="adv" ${S.stage!=='decide'?'disabled':''}>Wait 3 more minutes</button><button data-a="reset">Start over</button></div>`}
function render(){
 $('#app').innerHTML=`<div class="top"><div class="logo"><i>N</i>NEXUS</div><div class="portal">Approvals</div><div class="sp"></div><span class="sim">Simulated environment</span><span class="me">Rohan Mehta, Manager</span></div>
 <div class="wrap">${strips()}${head()}<div style="position:relative;height:${30+CH+4}px">${chart()}${buttons()}</div><div class="note n-amb" style="margin-top:12px"><b>A restart brings payments back, not the cause.</b> The likely cause is release 4.18, so Priya is asked to review it afterwards.</div>${detail()}</div>${modal()}${demo()}`;fitScale();
 const a=$('#ack');if(a)a.focus();const c=$('#code');if(c&&S.ack&&!/^\d{6}$/.test(S.code))c.focus()}
function run(){S.stage='running';S.p=0;S.modal=null;render();
 const iv=setInterval(()=>{S.p=Math.min(1,S.p+.015);const el=$('#act');if(el)el.setAttribute('stroke-dashoffset',1-S.p);const t=$('#stepTxt');if(t)t.textContent=S.p<.34?'Restarting instance 1':S.p<.67?'Restarting instance 2':'Checking (sped up)';
  if(S.p>=1){clearInterval(iv);S.stage='done';render()}},70)}
document.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b)return;const a=b.dataset.a;
 if(a==='approve'){S.modal='approve';S.err=''}if(a==='reject')S.modal='reject';if(a==='close')S.modal=null;
 if(a==='later')S.stage='later';if(a==='undolater')S.stage='decide';
 if(a==='open')S.open=S.open===b.dataset.k?null:b.dataset.k;
 if(a==='adv')S.nowM=Math.min(EXP-1,S.nowM+3);
 if(a==='reset')Object.assign(S,{stage:'decide',nowM:24,modal:null,ack:false,code:'',err:'',p:0,open:null});
 if(a==='confirm'){if(b.getAttribute('aria-disabled')==='true'){S.err=!S.ack?'Tick the box to continue.':'Enter all 6 digits.';render();return}run();return}
 if(a==='sendreject'){const x=document.querySelector('input[name=r]:checked');S.reason=x?x.value:'';S.modal=null;S.stage='rejected'}
 render()});
document.addEventListener('input',e=>{if(e.target.id==='ack')S.ack=e.target.checked;if(e.target.id==='code'){S.code=e.target.value.replace(/\D/g,'');e.target.value=S.code}
 const g=$('#go');if(g)g.setAttribute('aria-disabled',String(!(S.ack&&/^\d{6}$/.test(S.code))));if(S.err){S.err='';const er=$('#err');if(er)er.textContent=''}});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&S.modal){S.modal=null;render()}});
render();
