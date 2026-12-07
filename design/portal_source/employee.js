const S={chat:[],ticket:false,step:0,done:false};
S.chat=[{f:'me',t:'My VPN keeps disconnecting every few minutes.'},{f:'bot',h:'That is usually an out-of-date VPN app. Try this:<ol><li>Quit the VPN app completely.</li><li>Open it and choose <b>Check for updates</b>.</li><li>Reconnect and wait 5 minutes.</li></ol><span class="src">From the VPN troubleshooting guide, updated 12 Nov</span>'}];
const STEPS=[['Sent','22:14'],['IT is looking','Priya Nair'],['Being fixed',''],['Fixed','']];
const MSG=[null,'Priya from IT has picked this up and is looking at it now.','Found it: your laptop has an old VPN client. Priya is updating it remotely. You do not need to do anything.','It should be fixed now. Is your VPN staying connected?'];
function journey(){return `<div class="panel" style="margin-bottom:14px"><div style="display:flex;justify-content:space-between;align-items:baseline"><h2 style="font-size:20px">VPN keeps disconnecting</h2><span class="mono sub" style="font-size:13px">INC-0144</span></div>
 <div style="margin:18px 0 8px;display:grid;gap:0">${STEPS.map(([t,s],i)=>{const done=i<S.step||S.done&&i===3,now=i===S.step&&!S.done;const c=done?'#12694A':now?'#1D4ED8':'#BAC4D1';
  return `<div style="display:flex;gap:14px;position:relative;padding-bottom:${i<3?22:0}px">${i<3?`<div style="position:absolute;left:10px;top:22px;bottom:0;width:3px;background:${done?'#12694A':'#D5DCE5'}"></div>`:''}<div style="flex:none;width:23px;height:23px;border-radius:50%;background:${done||now?c:'#fff'};border:3px solid ${c};color:#fff;font-size:12px;font-weight:800;display:grid;place-items:center">${done?'✓':''}</div><div><b style="${!done&&!now?'color:#4F5B6E':''}">${t}</b>${now?`<div class="sub" style="font-size:14px">${i===0?'IT usually picks this up within 30 minutes.':i===1?'Priya is on it.':i===2?'No action needed from you.':'Waiting for your answer below.'}</div>`:''}</div></div>`}).join('')}</div></div>`}
function render(){
 const last=S.chat[S.chat.length-1];
 const qr=S.ticket&&S.step===3&&!S.done?`<div class="qr"><button data-a="yes">Yes, it works</button><button data-a="no">No, still disconnecting</button></div>`:(last.f==='bot'&&!S.ticket&&!S.done?`<div class="qr"><button data-a="fixed">That fixed it</button><button data-a="notfixed">Still not working</button><button data-a="talk">Talk to IT</button></div>`:'');
 $('#app').innerHTML=`<div class="top"><div class="logo"><i>N</i>NEXUS</div><div class="portal">Help</div><div class="sp"></div><span class="me">Ana Rao</span></div>
 <div class="wrap" style="padding-top:28px"><h1 style="font-size:36px">How can we help, Ana?</h1><div class="sub" style="margin:2px 0 20px">Ask in your own words. If we cannot fix it here, IT takes over and you will not need to explain again.</div>
 <div style="display:grid;grid-template-columns:1fr 440px;gap:28px;align-items:start"><div><div class="trans" id="tr" aria-live="polite">${S.chat.map(m=>`<div class="turn"><div class="who">${m.f==='me'?'You':'NEXUS'}</div><div class="say ${m.f}">${m.h||esc(m.t)}</div></div>`).join('')}${qr}</div>
 <form id="f" class="compose"><input id="in" aria-label="Your message" placeholder="Type here"><button class="btn pri" style="width:110px">Send</button></form></div>
 <div>${S.ticket?journey():`<div class="panel" style="margin-bottom:14px"><div class="sub">No open requests</div></div>`}<div class="sub" style="font-size:14px;margin:6px 4px 8px">Earlier</div><div class="old"><span>Laptop battery drains fast</span><span class="pill p-grn">Fixed 2 Dec</span></div><div class="old"><span>Access to shared drive</span><span class="pill p-grn">Fixed 28 Nov</span></div></div></div></div>
 <div class="demo" role="group" aria-label="Prototype controls"><span>Prototype only</span><button data-a="adv" ${S.ticket&&S.step<3?'':'disabled'}>IT moves it forward</button><button data-a="reset">Start over</button></div>`;fitScale();const t=$('#tr');if(t)t.scrollTop=t.scrollHeight}
function say(me,h){S.chat.push({f:'me',t:me},{f:'bot',h})}
document.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b||b.tagName==='FORM')return;const a=b.dataset.a;
 if(a==='fixed'){say('That fixed it','Glad it is sorted. Message us any time.');S.done=true}
 if(a==='notfixed'||a==='talk'){say(a==='talk'?'Talk to IT':'Still not working','Sorry about that. I have sent this to IT as <b>INC-0144</b> with what we already tried. You can follow it on the right.');S.ticket=true;S.step=0}
 if(a==='adv'&&S.step<3){S.step++;S.chat.push({f:'bot',h:MSG[S.step]})}
 if(a==='yes'){S.chat.push({f:'me',t:'Yes, it works'},{f:'bot',h:'Great. I have closed INC-0144. Thanks for letting us know.'});S.done=true}
 if(a==='no'){S.chat.push({f:'me',t:'No, still disconnecting'},{f:'bot',h:'Thanks. I have reopened INC-0144 and told Priya it is still failing.'});S.step=1}
 if(a==='reset'){S.chat=[S.chat[0],S.chat[1]];S.ticket=false;S.step=0;S.done=false}
 render()});
document.addEventListener('submit',e=>{e.preventDefault();const i=$('#in'),v=i.value.trim();if(!v)return;say(v,'Thanks. I am checking our guides. If this is urgent, choose <b>Talk to IT</b> and I will pass it on with everything you have told me.');render();$('#in').focus()});
render();
