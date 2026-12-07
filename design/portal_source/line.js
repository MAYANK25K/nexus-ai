// shared: the incident line. minutes since 21:50. NOW starts at 22:14 (m=24). Request expires 22:40 (m=50).
const CURVE=[[0,.3],[5,.3],[10,.4],[12,1.2],[14,4],[16,9],[18,13],[20,16.9],[22,18],[24,18.4]];
const EVENTS=[{m:5,t:'Release 4.18 deployed',r:1},{m:12,t:'Both pools full',r:2},{m:15,t:'Arjun Das reports it',r:1},{m:20,t:'Priya asks',r:2}];
const EXP=50,MMAX=55;
const hm=m=>{const t=21*60+50+Math.round(m);return String(Math.floor(t/60)%24).padStart(2,'0')+':'+String(t%60).padStart(2,'0')};
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const curveTo=nowM=>{const c=CURVE.filter(p=>p[0]<=nowM);for(let m=25;m<=nowM;m++)c.push([m,Math.min(22,18.4+(m-24)*0.7)]);return c};
const HASH1='7F3A91C2 5B0E4D17 A2C88F60 1D9B3E4A',HASH2='C05F7712 8AE46B39 F1027DC5 64B9A08E';
// geometry of the approve branch, relative to NOW
function approvePts(nowM,v0,tx,Y){return [[nowM,v0],[nowM+1.4,v0],[nowM+1.8,.8],[nowM+6.8,.8]].map(([m,v])=>`${tx(m).toFixed(1)} ${Y(v).toFixed(1)}`)}
function approveD(nowM,v0,tx,Y){const p=approvePts(nowM,v0,tx,Y);return 'M'+p.join(' L')}
function pastCurve(nowM,tx,Y){return 'M'+curveTo(nowM).map(([m,v])=>`${tx(m).toFixed(1)} ${Y(v).toFixed(1)}`).join(' L')}
function axisAndEvents(o,tx,nowM,top,bottom,grid){
 let s='';
 for(const m of [0,10,20,30,40])s+=`<line x1="${tx(m)}" y1="${top}" x2="${tx(m)}" y2="${bottom}" stroke="#E7EBF1"/>`;
 for(const [m,l] of [[0,'21:50'],[10,'22:00'],[20,'22:10'],[30,'22:20'],[40,'22:30']]){if(Math.abs(m-nowM)>3)s+=`<text x="${tx(m)}" y="${top-8}" text-anchor="middle" font-size="13" fill="#4F5B6E" font-weight="500">${l}</text>`}
 // expiry
 s+=`<line x1="${tx(EXP)}" y1="${top}" x2="${tx(EXP)}" y2="${bottom}" stroke="#7A4D00" stroke-width="1.5" stroke-dasharray="5 4"/><text x="${tx(EXP)}" y="${top-8}" text-anchor="middle" font-size="13" font-weight="700" fill="#7A4D00">Expires 22:40</text>`;
 return s}
function eventTrack(tx,nowM,base){
 let s=`<line x1="${tx(0)}" y1="${base}" x2="${tx(nowM)}" y2="${base}" stroke="#8D99AD" stroke-width="1.5"/>`;
 const ry={1:base-60,2:base-34};
 for(const e of EVENTS){const x=tx(e.m),y=ry[e.r];
  const left=e.m===20;
  s+=`<line x1="${x}" y1="${base}" x2="${x}" y2="${y-4}" stroke="#8D99AD"/><circle cx="${x}" cy="${base}" r="5" fill="#fff" stroke="#141C2B" stroke-width="2"/>`;
  s+=`<text x="${left?x-8:x+8}" y="${y}" font-size="13" font-weight="600" fill="#141C2B" text-anchor="${left?'end':'start'}"><tspan class="mono" font-size="12" fill="#4F5B6E">${hm(e.m)} </tspan>${esc(e.t)}</text>`}
 return s}
function nowMarker(tx,nowM,top,bottom){const x=tx(nowM);return `<line x1="${x}" y1="${top}" x2="${x}" y2="${bottom}" stroke="#141C2B" stroke-width="2"/><rect x="${x-44}" y="${top-26}" width="88" height="22" rx="5" fill="#141C2B"/><text x="${x}" y="${top-10}" text-anchor="middle" font-size="13" font-weight="700" fill="#fff">Now ${hm(nowM)}</text>`}
function fitScale(){const z=Math.min(1,innerWidth/1440);document.querySelector('.wrap').style.zoom=z}
addEventListener('resize',fitScale);

const X0=24,X1=1094,tx=m=>X0+m*(X1-X0)/MMAX,CH=330;
function past(nm,v0){ // one tall card: what happened
 const nx=tx(nm),base=30+CH-34,Y=v=>base-v*11;
 let s=`<rect x="0" y="30" width="${nx}" height="${CH}" rx="10" fill="#fff" stroke="#D5DCE5"/>`;
 s+=`<text x="20" y="62" font-family="Red Hat Display" font-size="19" font-weight="800">What happened</text>`;
 s+=`<line x1="20" y1="${Y(.3)}" x2="${nx-12}" y2="${Y(.3)}" stroke="#8D99AD" stroke-dasharray="4 4"/><text x="22" y="${Y(.3)+18}" font-size="13" fill="#4F5B6E">Usually 0.3%</text>`;
 s+=`<path d="M${curveTo(nm).map(([m,v])=>`${(20+m*(nx-40)/nm).toFixed(1)} ${Y(v).toFixed(1)}`).join(' L')}" fill="none" stroke="#B3202F" stroke-width="3.5" stroke-linejoin="round"/>`;
 const px=m=>20+m*(nx-40)/nm;
 for(const [m,t,dy,en] of [[5,'21:55  Release 4.18',-104,0],[12,'22:02  Pools full',-52,1]]){const v=CURVE.find(c=>c[0]===m)[1];s+=`<line x1="${px(m)}" y1="${Y(v)}" x2="${px(m)}" y2="${Y(v)+dy+8}" stroke="#4F5B6E"/><circle cx="${px(m)}" cy="${Y(v)}" r="5" fill="#fff" stroke="#141C2B" stroke-width="2"/><text x="${en?px(m)-8:px(m)+8}" y="${Y(v)+dy+4}" text-anchor="${en?'end':'start'}" font-size="14" font-weight="600">${t}</text>`}
 s+=`<circle cx="${px(nm)}" cy="${Y(v0)}" r="6" fill="#B3202F"/><text x="${px(nm)-12}" y="${Y(v0)-12}" text-anchor="end" font-family="Red Hat Display" font-size="26" font-weight="800" fill="#B3202F">${v0.toFixed(1)}% failing</text>`;
 return s}
