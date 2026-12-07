// NEXUS Admin portal prototype. Fixed demo data. The rules shown come from SECURITY_ARCHITECTURE.md (MFA and privileged access).
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ROLES=['Employee','IT Operator','Manager','Org Admin','Auditor'];
const needsCode=r=>r!=='Employee';              // roles whose permissions require a sign-in code
const clock=t=>{const m=22*60+14+t;return String(Math.floor(m/60)%24).padStart(2,'0')+':'+String(m%60).padStart(2,'0')};
const first=n=>n.split(' ')[0];
const P0=()=>[
 {id:1,name:'Rohan Mehta',role:'Manager',dept:'Operations',code:'on'},
 {id:2,name:'Priya Nair',role:'IT Operator',dept:'IT',code:'on'},
 {id:3,name:'Arjun Das',role:'Employee',dept:'Sales',code:'na'},
 {id:4,name:'Ana Rao',role:'Employee',dept:'Support',code:'na'},
 {id:5,name:'Sana Kulkarni',role:'Auditor',dept:'Finance',code:'on'},
 {id:6,name:'Kiran Pillai',role:'Org Admin',dept:'IT',code:'on'},
 {id:7,name:'Vikram Shah',role:'Manager',dept:'Operations',code:'notset',invited:true},
 {id:8,name:'Neha Iyer',role:'Org Admin',dept:'IT',code:'on',me:true}];
const S0=()=>({people:P0(),sel:1,mode:'reset',q:'',rf:'All roles',reason:'',code:'',err:'',mfa:null,t:0,pend:{},msg:'',modal:null,newRole:null,inv:{name:'',role:'Employee',dept:'',code:'',err:''}});
let S=S0();
const fresh=()=>S.mfa!==null&&S.t-S.mfa<5;
const agoTxt=()=>{const a=S.t-S.mfa;return a<1?'just now':a===1?'1 minute ago':a+' minutes ago'};
const person=()=>S.people.find(p=>p.id===S.sel);
const okCode=c=>/^\d{6}$/.test(c);

function codePill(p){
 if(S.pend[p.id])return '<span class="pill p-amb">! Reset in 24 h</span>';
 return p.code==='on'?'<span class="pill p-grn">✓ On</span>':p.code==='na'?'<span class="pill p-gry">Not required</span>':'<span class="pill p-amb">! Not set up</span>'}
const statusTxt=p=>p.me?'This is you':S.pend[p.id]?'Reset pending':p.invited?'Invited':'Active';
function filtered(){const q=S.q.trim().toLowerCase();
 return S.people.filter(p=>(S.rf==='All roles'||p.role===S.rf)&&(!q||[p.name,p.role,p.dept].some(x=>x.toLowerCase().includes(q))))}
function rows(){const l=filtered();
 if(!l.length)return `<tr><td colspan="5" style="height:80px;color:var(--mute)">Nobody matches. Clear the search or choose All roles.</td></tr>`;
 return l.map(p=>`<tr class="${p.id===S.sel?'sel':''}" data-a="pick" data-id="${p.id}"><td><button class="rowbtn" data-a="pick" data-id="${p.id}" aria-pressed="${p.id===S.sel}">${esc(p.name)}</button></td><td>${p.role}</td><td>${esc(p.dept)}</td><td>${codePill(p)}</td><td>${statusTxt(p)}</td></tr>`).join('')}

function mfaBlock(){
 if(fresh())return `<div class="okline">✓ You confirmed your sign-in code ${agoTxt()}. Valid for 5 minutes.</div>`;
 return `<label class="lb" for="code">Confirm your sign-in code <span class="m" style="font-weight:400">(demo: any 6 digits)</span></label><div style="display:flex;gap:10px"><input id="code" class="field mono" style="letter-spacing:.3em;text-align:center" inputmode="numeric" maxlength="6" autocomplete="one-time-code" value="${esc(S.code)}"><button class="btn" style="width:130px;margin:0" data-a="mfa">Confirm</button></div><p class="cap-d">Role changes and resets need a code entered in the last 5 minutes.</p>`}
const canGo=()=>fresh()&&S.reason.trim().length>0;
function reasonBlock(){return `<label class="lb" for="reason">Reason (required)</label><textarea id="reason" class="field" placeholder="For example: phone lost, identity checked in person">${esc(S.reason)}</textarea>`}
function kv(r){return `<dl class="kv">${r.map(([a,b])=>`<dt>${a}</dt><dd>${b}</dd>`).join('')}</dl>`}

function panel(){
 const p=person();
 if(!p)return `<h2>Select a person</h2><p class="sub">Choose a row to change a role or reset a sign-in code.</p><div class="empty">Three rules apply to every change here:<br>1. You cannot change your own role or sign-in code.<br>2. Each change needs a sign-in code from the last 5 minutes.<br>3. Everything is written to the audit log with your reason.</div>`;
 const msg=S.msg?`<div class="note n-grn" role="status">${S.msg}</div>`:'';
 if(p.me)return `<h2>${esc(p.name)}</h2><p class="sub">${p.role}. This is you.</p><div class="note n-blue" style="margin-top:16px">Your own role and sign-in code can only be changed by another Org Admin. This stops one person from giving themselves more power.</div>${msg}`;
 const canReset=p.code==='on';
 const mode=canReset?S.mode:'role';
 const seg=`<div class="seg" role="group" aria-label="What to change"><button data-a="mode" data-m="reset" aria-pressed="${mode==='reset'}" ${canReset?'':'aria-disabled="true" title="Nothing to reset: no sign-in code is active"'}>Reset sign-in code</button><button data-a="mode" data-m="role" aria-pressed="${mode==='role'}">Change role</button></div>`;
 const head=`<h2>${esc(p.name)}</h2><p class="sub">${p.role}, ${esc(p.dept)}${p.invited?'. Invited, not signed in yet.':''}</p>`;
 if(mode==='reset'&&S.pend[p.id]){const at=S.pend[p.id].t;
  return head+`<div class="note n-amb" style="margin-top:16px"><b>Reset started at ${clock(at)}.</b> It takes effect tomorrow at ${clock(at)}.</div>`+kv([['Told',`${first(p.name)} and all Org Admins`],['Can cancel',`${first(p.name)}, at any time before it takes effect`],['Meanwhile','Approving, administering and audit rights stay off until a new code is set up']])+`<p class="cap-d">Only ${first(p.name)} can cancel it. You cannot finish it early.</p>`+msg}
 let body;
 if(mode==='reset'){
  body=kv([['Takes effect',`In 24 hours, tomorrow at ${clock(S.t)}`],['Told now',`${first(p.name)} and all Org Admins`],['Can cancel',`${first(p.name)}, at any time before it takes effect`],['Meanwhile','Approving, administering and audit rights stay off until a new code is set up'],['Recorded','In the audit log, with your name and reason']])+`<p class="cap-d">24 hours is the proposed delay. It is tuned in Phase 2.</p>`+reasonBlock()+mfaBlock()+`<div style="margin-top:18px"><button class="btn pri" data-a="doreset" aria-disabled="${!canGo()}">Start 24-hour reset for ${esc(first(p.name))}</button><button class="btn" data-a="clear">Cancel</button></div>`}
 else{
  const nr=S.newRole&&S.newRole!==p.role?S.newRole:p.role;
  const willNeed=needsCode(nr)&&p.code!=='on';
  body=`<label class="lb" for="nr">New role</label><select id="nr" class="field">${ROLES.map(r=>`<option ${r===nr?'selected':''}>${r}</option>`).join('')}</select>`+kv([['Takes effect','Now'],['Sign-in code',needsCode(nr)?(p.code==='on'?'Already on':'Needed. Their approving and admin rights stay off until they set one up'):'Not required for this role'],['Recorded','In the audit log, with your name and reason']])+reasonBlock()+mfaBlock()+`<div style="margin-top:18px"><button class="btn pri" data-a="dorole" aria-disabled="${!(canGo()&&nr!==p.role)}">${nr===p.role?'Choose a different role':`Make ${esc(first(p.name))} ${nr}`}</button><button class="btn" data-a="clear">Cancel</button></div>`}
 return head+seg+body+`<div class="err" id="err" role="alert" style="color:var(--dbad);min-height:20px;margin-top:8px;font-size:14px">${S.err}</div>`+msg}

function modal(){if(S.modal!=='invite')return '';const v=S.inv,admin=v.role==='Org Admin';
 return `<div class="modalbg"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="mt"><h2 id="mt">Invite a person</h2><div class="sub">They get an email to set a password${needsCode(v.role)?' and a sign-in code':''}.</div>
 <label class="sub" for="in-name" style="display:block;margin-top:14px">Name</label><input id="in-name" class="field" value="${esc(v.name)}" autocomplete="off">
 <label class="sub" for="in-dept" style="display:block;margin-top:12px">Department</label><input id="in-dept" class="field" value="${esc(v.dept)}" autocomplete="off">
 <label class="sub" for="in-role" style="display:block;margin-top:12px">Role</label><select id="in-role" class="field">${ROLES.map(r=>`<option ${r===v.role?'selected':''}>${r}</option>`).join('')}</select>
 ${needsCode(v.role)?`<div class="note n-amb" style="margin-top:12px;font-size:14px">${admin?'Inviting an Org Admin needs your sign-in code. ':''}This role can act only after the person sets up a sign-in code.</div>`:''}
 ${admin&&!fresh()?`<label class="sub" for="in-code" style="display:block;margin-top:12px">Your sign-in code (demo: any 6 digits)</label><input id="in-code" class="field mono" inputmode="numeric" maxlength="6" value="${esc(v.code)}">`:''}
 <div class="err" id="inerr" role="alert">${v.err}</div>
 <div class="mbtns"><button class="btn" data-a="close">Go back</button><button class="btn pri" data-a="sendinv">Send invite</button></div></div></div>`}

function demo(){const pend=S.people.find(p=>S.pend[p.id]);
 return `<div class="demo" role="group" aria-label="Prototype controls"><span>Prototype only</span><button data-a="wait">Wait 6 minutes</button><button data-a="cancelreset" ${pend?'':'disabled'}>${pend?esc(first(pend.name))+' cancels the reset':'Person cancels a reset'}</button><button data-a="reset">Start over</button></div>`}

function render(){
 const roleOpts=['All roles',...ROLES];
 $('#app').innerHTML=`<div class="top"><div class="logo"><i>N</i>NEXUS</div><div class="portal">Admin</div><nav class="tabs" aria-label="Admin sections"><button class="tab on" aria-current="page">People</button>${['Documents','Agents','Tracing'].map(t=>`<button class="tab" aria-disabled="true" title="Not built in this prototype">${t}</button>`).join('')}</nav><div class="sp"></div><span class="sim">Simulated environment</span><span class="me">Neha Iyer, Org Admin</span></div>
 <div class="split"><main class="lpane"><div class="head"><div><h1>People and access</h1><div class="sub" style="margin-top:4px">Acme Technologies. Anyone who can approve, administer or audit must use a sign-in code.</div></div><button class="btn pri" data-a="invite">Invite a person</button></div>
 <div class="filters"><div style="flex:2"><label for="q">Search</label><input id="q" class="field" placeholder="Name, role or department" value="${esc(S.q)}" autocomplete="off"></div><div><label for="rf">Role</label><select id="rf" class="field">${roleOpts.map(r=>`<option ${r===S.rf?'selected':''}>${r}</option>`).join('')}</select></div></div>
 <table class="tbl"><thead><tr><th>Name</th><th>Role</th><th>Department</th><th>Sign-in code</th><th>Status</th></tr></thead><tbody id="rows">${rows()}</tbody></table>
 <div class="foot"><div>${S.people.filter(p=>p.invited).map(p=>`<p>${esc(p.name)} cannot approve anything until a sign-in code is set up.</p>`).join('')}<p>Your own role and sign-in code can only be changed by another Org Admin.</p></div></div></main>
 <aside class="rpane" aria-label="Change panel" aria-live="polite">${panel()}</aside></div>${modal()}${demo()}`}

function toast(m){S.msg=m}
document.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b)return;const a=b.dataset.a,p=person();
 if(a==='pick'){S.sel=+b.dataset.id;S.reason='';S.code='';S.err='';S.msg='';S.newRole=null}
 if(a==='mode'){if(b.getAttribute('aria-disabled')==='true')return;S.mode=b.dataset.m;S.err='';S.msg=''}
 if(a==='clear'){S.reason='';S.err='';S.newRole=null;S.msg=''}
 if(a==='mfa'){if(!okCode(S.code)){S.err='Enter all 6 digits.';render();return}S.mfa=S.t;S.code='';S.err=''}
 if(a==='doreset'){if(!canGo()){S.err=!fresh()?'Confirm your sign-in code first.':'Write a reason first.';render();return}
  S.pend[p.id]={t:S.t};S.reason='';S.err='';S.msg=`Started. ${esc(p.name)} and all Org Admins have been told. It is in the audit log.`}
 if(a==='dorole'){const nr=S.newRole;if(!canGo()||!nr||nr===p.role){S.err=!fresh()?'Confirm your sign-in code first.':!S.reason.trim()?'Write a reason first.':'Choose a different role.';render();return}
  const old=p.role;p.role=nr;if(needsCode(nr)&&p.code==='na')p.code='notset';if(!needsCode(nr))p.code='na';
  S.reason='';S.err='';S.newRole=null;S.msg=`${esc(p.name)} is now ${nr} (was ${old}). In the audit log.`+(needsCode(nr)&&p.code!=='on'?' Their rights stay off until a sign-in code is set up.':'')}
 if(a==='invite'){S.modal='invite';S.inv={name:'',role:'Employee',dept:'',code:'',err:''}}
 if(a==='close')S.modal=null;
 if(a==='sendinv'){const v=S.inv;
  if(!v.name.trim()||!v.dept.trim()){v.err='Enter a name and department.';render();return}
  if(v.role==='Org Admin'&&!fresh()){if(!okCode(v.code)){v.err='Enter your 6-digit sign-in code.';render();return}S.mfa=S.t}
  const id=Math.max(...S.people.map(x=>x.id))+1;S.people.push({id,name:v.name.trim(),role:v.role,dept:v.dept.trim(),code:needsCode(v.role)?'notset':'na',invited:true});S.sel=id;S.modal=null;S.msg='Invite sent. It is in the audit log.';S.reason='';S.mode='role'}
 if(a==='wait')S.t+=6;
 if(a==='cancelreset'){const x=S.people.find(q=>S.pend[q.id]);if(x){delete S.pend[x.id];S.sel=x.id;S.msg=`${esc(first(x.name))} cancelled the reset. Nothing changed. It is in the audit log.`}}
 if(a==='reset'){S=S0()}
 render();
 const f=document.querySelector('.modal input, .modal select');if(S.modal&&f&&a==='invite')f.focus()});
document.addEventListener('input',e=>{const t=e.target,id=t.id;
 if(id==='q'){S.q=t.value;$('#rows').innerHTML=rows();return}
 if(id==='reason'||id==='code'){if(id==='code'){S.code=t.value.replace(/\D/g,'');t.value=S.code}else S.reason=t.value;
  const g=document.querySelector('[data-a=doreset],[data-a=dorole]');if(g){const p=person();g.setAttribute('aria-disabled',String(!(canGo()&&(g.dataset.a==='doreset'||(S.newRole&&S.newRole!==p.role)))))}return}
 if(id==='in-name')S.inv.name=t.value;if(id==='in-dept')S.inv.dept=t.value;if(id==='in-code'){S.inv.code=t.value.replace(/\D/g,'');t.value=S.inv.code}});
document.addEventListener('change',e=>{const id=e.target.id;
 if(id==='rf'){S.rf=e.target.value;render();$('#rf').focus()}
 if(id==='nr'){S.newRole=e.target.value;render();$('#nr').focus()}
 if(id==='in-role'){S.inv.role=e.target.value;S.inv.err='';render();$('#in-role').focus()}});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&S.modal){S.modal=null;render()}});
render();
