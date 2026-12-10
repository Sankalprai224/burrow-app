"use strict";
const $=id=>document.getElementById(id);
const PAGES=["home","device","stats","files","sharing","speed","diagnostics","settings"], HISTORY=60;
let token="",state=null,registering=false,busy=false,actionError="";
let lastError="",history_=[],last=null,hover=null,peersShown="",targetsShown="",lastStats=null,wanted="";
const THEMES=[["","System"],["light","Light"],["dark","Dark"],["sand","Sand"],["sage","Sage"],["mist","Mist"],["forest","Forest"],["ocean","Ocean"],["dusk","Dusk"]];

/* update in place, so hover, focus and selections survive a refresh */
function sync(box,items,key,make,update){
  const old=new Map([...box.children].map(n=>[n.dataset.key,n]));
  let prev=null;
  items.forEach((it,i)=>{
    const k=String(key(it,i));
    let n=old.get(k);
    if(n)old.delete(k);else{n=make(it);n.dataset.key=k}
    update(n,it);
    const at=prev?prev.nextSibling:box.firstChild;
    if(n!==at)box.insertBefore(n,at);
    prev=n;
  });
  old.forEach(n=>n.remove());
}
const set=(n,t)=>{if(n.textContent!==t)n.textContent=t};
function toast(msg,bad){
  if([...$("toasts").children].some(t=>t.textContent===msg))return;
  const t=el("div",{className:"toast"+(bad?" bad":""),textContent:msg});
  t.onclick=()=>t.remove();$("toasts").append(t);
  setTimeout(()=>t.remove(),bad?7000:2500);
}
function ask(msg){
  return new Promise(done=>{const d=$("ask");$("askmsg").textContent=msg;d.returnValue="no";
    d.onclose=()=>done(d.returnValue==="yes");d.showModal()});
}
/* "helix-HP-ProBook-445-14-inch" -> "helix-HP-ProBook" */
function shortName(n){
  if(!n||n.length<=18)return n;
  let out="";
  for(const part of n.split("-")){const next=out?out+"-"+part:part;if(next.length>18)break;out=next}
  return out||n.slice(0,17)+"\u2026";
}
const label=p=>p.alias||shortName(p.name)||p.ip;
function el(tag,props,...kids){const e=Object.assign(document.createElement(tag),props);e.append(...kids);return e}
const bytes=n=>{const u=["B","KB","MB","GB","TB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};
const duration=s=>s<60?s+" s":s<3600?Math.floor(s/60)+" min":Math.floor(s/3600)+" h "+Math.floor(s%3600/60)+" min";
const ms=v=>v<0?"-":(v<10?v.toFixed(1):Math.round(v))+" ms";

async function api(path,body){
  const r=await fetch(path,{method:body?"POST":"GET",headers:{"X-Burrow-Token":token},body:body&&JSON.stringify(body),cache:"no-store"}).catch(()=>{throw new TypeError(LOST)});
  const text=await r.text();let data={};try{data=JSON.parse(text)}catch(e){}
  if(!r.ok)throw new Error(data.error||"Burrow is not responding. Reopen the app.");
  return data;
}
function error(msg){$("loginerr").textContent=msg||""}
function fail(e){actionError=e.message;if(state&&state.signed_in)toast(actionError,true);else error(actionError)}
async function act(path,body){
  busy=true;actionError="";error("");
  try{render(await api(path,body||{}))}catch(e){fail(e)}
  busy=false;if(state)render(state);
}
function copyText(btn,text){navigator.clipboard.writeText(text).then(()=>toast("Copied "+(text.length>40?"text":text)),()=>toast("Could not copy",true))}
function ipButton(ip){const b=el("button",{className:"ip",title:"Copy",textContent:ip});b.onclick=()=>copyText(b,ip);return b}
function applyTheme(t){if(t)document.documentElement.dataset.theme=t;else delete document.documentElement.dataset.theme}

/* pages */
const route=()=>location.hash.slice(1).split("/");
function page(){const p=route()[0];return PAGES.includes(p)?p:"home"}
function showPage(){
  const p=page();
  PAGES.forEach(n=>{$(n).hidden=n!==p;$(n).classList.remove("enter")});
  $(p).classList.add("enter");
  document.querySelector("main").scrollTop=0;scrollTo(0,0);
  $(p).onanimationend=()=>$(p).classList.remove("enter");
  document.querySelectorAll("nav a").forEach(a=>{if(a.hash==="#"+p)a.setAttribute("aria-current","page");else a.removeAttribute("aria-current")});
  peersShown="";if(state)render(state);
  $("dangerzone").open=false;$("delete").reset();
  actionError="";error("");
  if(p==="files")loadInbox();
  if(p==="settings")loadSettings();
  if(p==="sharing")loadShares();
  if(p==="speed")loadSpeed();
  if(p==="diagnostics")loadDiagnostics();
}

/* sidebar, home and device */
const online=p=>p.online?(p.path==="Relay"?"Relay":"Peer to peer"):"Offline";
function renderDevices(s){
  const q=$("search").value.trim().toLowerCase();
  const found=s.peers.filter(p=>!q||(p.name+" "+(p.alias||"")+" "+p.ip).toLowerCase().includes(q));
  const own=found.filter(p=>!p.access||p.access==="own"),other=found.filter(p=>!own.includes(p));
  const items=[];
  if(own.length)items.push({head:"My devices"},...own);
  if(other.length)items.push({head:"Shared"},...other);
  if(!found.length)items.push({note:q?"No match.":s.connected?"No other devices yet.":"Connect to see your devices."});
  sync($("devices"),items,it=>it.head||(it.note?"note":it.ip),
    it=>it.head?el("h2"):it.note?el("p",{className:"mute"}):el("a",{className:"dev",href:"#device/"+it.ip},
      el("span",{className:"dot"}),el("span",{className:"grow"},el("span"),el("span",{className:"mute",textContent:it.ip}))),
    (n,it)=>{
      if(it.head||it.note)return set(n,it.head||it.note);
      n.firstChild.className="dot"+(it.online?" on":"");n.title=(it.name||it.ip)+(it.online?" (online)":" (offline)");
      set(n.lastChild.firstChild,label(it));
      n.toggleAttribute("data-current",route()[1]===it.ip);
    });
}
const short=(t,n)=>t.length>n?t.slice(0,n-1)+"\u2026":t;
function drawMap(s){
  const kids=[],cx=400,cy=170,peers=s.peers.slice(0,10);
  peers.forEach((p,i)=>{
    const a=2*Math.PI*i/peers.length-(peers.length===2?0:Math.PI/2),x=cx+290*Math.cos(a),y=cy+120*Math.sin(a);
    const edge=svg("line",{x1:cx,y1:cy,x2:x,y2:y,class:"edge"+(p.online?" live":"")+(p.path==="Relay"?" relay":"")});
    const delay=svg("text",{x:(cx+x)/2,y:(cy+y)/2+4,class:"delay"});delay.dataset.ip=p.ip;
    kids.push(edge,delay);
    const g=svg("a",{href:"#device/"+p.ip,class:"node"+(p.online?" on":"")});
    // above the circle in the top half, so the line to the centre never crosses it
    g.append(svg("circle",{cx:x,cy:y,r:22}),svg("text",{x,y:y+5,class:"initial"},label(p)[0].toUpperCase()),svg("text",{x,y:y<cy-1?y-30:y+40},short(label(p),18)));
    g.onmouseenter=g.onfocus=()=>edge.classList.add("hot");
    g.onmouseleave=g.onblur=()=>edge.classList.remove("hot");
    kids.push(g);
  });
  const me=svg("g",{class:"node me"+(s.connected?" on":"")});
  me.append(svg("circle",{cx,cy,r:34}),svg("text",{x:cx,y:cy+6,class:"initial"},(s.host||"?")[0].toUpperCase()),svg("text",{x:cx,y:cy+54},"This device"));
  kids.push(me);
  if(!peers.length)kids.push(svg("text",{x:cx,y:cy+90},s.connected?"No other devices yet. Sign in on another one.":"Connect to see your devices here."));
  $("map").replaceChildren(...kids);
  mapLatency();
}
/* only the numbers change, so a hovered node keeps its highlight */
function mapLatency(){
  document.querySelectorAll("#map .delay").forEach(t=>{
    const d=lastStats&&lastStats.peers.find(x=>x.ip===t.dataset.ip);
    set(t,d&&d.online&&d.latency_ms>=0?ms(d.latency_ms):"");
  });
}
function sparks(){
  const max=Math.max(1024,...history_.map(h=>Math.max(h.down,h.up)));
  [["homedown","down"],["down","down"],["homeup","up"],["up","up"]].forEach(([id,k])=>{
    $(id+"spark").firstElementChild.setAttribute("points",history_.length<2?"":history_.map((h,i)=>
      (120*(HISTORY-history_.length+i)/(HISTORY-1)).toFixed(1)+","+(26-24*h[k]/max).toFixed(1)).join(" "));
  });
}
function renderDevice(){
  const ip=route()[1],p=state&&state.peers.find(x=>x.ip===ip);
  if(page()!=="device")return;
  const d=lastStats&&lastStats.peers.find(x=>x.ip===ip);
  set($("dname"),p?label(p):"Device not found");
  set($("davatar"),p?label(p)[0].toUpperCase():"?");
  if($("rename").dataset.ip!==ip&&p){$("rename").dataset.ip=ip;$("alias").value=p.alias||""}
  $("dstate").textContent=p?[p.online?"Online":state.connected?"Offline":"Not connected",p.access&&p.access!=="own"?p.access:"",label(p)!==p.name?p.name:""].filter(Boolean).join(" \u00b7 "):"";
  $("dip").textContent=ip||"";
  $("dnamerow").hidden=!(p&&p.host);$("dhost").textContent=p&&p.host?p.host+".burrow":"";
  $("dsend").disabled=!(p&&p.online&&state.connected&&(!p.access||p.access==="own"));
  $("dpath").textContent=p&&p.online?online(p):"-";
  $("dlatency").textContent=d&&d.online?ms(d.latency_ms):"-";
  $("dloss").textContent=d&&d.sent?Math.round(100*d.lost/d.sent)+" %":"-";
  $("drx").textContent=d?bytes(d.rx_bytes):"-";
  $("dtx").textContent=d?bytes(d.tx_bytes):"-";
}
function render(s){
  const wasSignedIn=state&&state.signed_in;
  state=s;
  $("login").hidden=s.signed_in;$("app").hidden=!s.signed_in;
  applyTheme(s.theme);
  if(!s.signed_in){history_=[];last=null;lastStats=null;peersShown=targetsShown="";return}
  if(!wasSignedIn)showPage();
  $("version").textContent=s.version;$("host").textContent=s.host;
  $("status").textContent=$("headline").textContent=s.connected?"Connected":s.connecting?"Connecting...":"Disconnected";
  set($("detail"),s.connected?"Your devices can reach this one":s.connecting?"Approve the permission prompt":s.error||"Press the button to reach your devices");
  $("power").disabled=s.connecting||busy;$("power").setAttribute("aria-label",s.connected?"Disconnect":"Connect");
  $("hero").classList.toggle("busy",s.connecting);
  if(s.error&&s.error!==lastError)toast(s.error,true);
  lastError=s.error;
  $("hero").classList.toggle("on",s.connected);
  $("toggle").setAttribute("aria-checked",s.connected);$("toggle").disabled=s.connecting||busy;
  $("myip").textContent=s.ip||"-";$("myip").disabled=!s.ip;
  $("online").textContent=s.peers.filter(p=>p.online).length+" / "+s.peers.length;
  const paths=new Set(s.peers.filter(p=>p.online).map(p=>p.path==="Relay"?"Relay":"P2P"));
  $("kind").textContent=!s.connected||!paths.size?"-":paths.size>1?"Mixed":[...paths][0];
  const key=JSON.stringify([s.peers,s.connected,s.host,location.hash,$("search").value]);
  if(key!==peersShown){peersShown=key;renderDevices(s);drawMap(s)}
  renderDevice();
  const own=s.connected?s.peers.filter(p=>p.online&&(!p.access||p.access==="own")):[];
  const tk=JSON.stringify(own.map(p=>[p.ip,p.name,p.alias]));
  if(tk!==targetsShown){
    targetsShown=tk;
    const chosen=$("target").value;
    $("target").replaceChildren(...own.map(p=>el("option",{value:p.ip,textContent:label(p)+" ("+p.ip+")"})));
    if(own.some(p=>p.ip===chosen))$("target").value=chosen;
    if(!own.length)$("target").append(el("option",{value:"",textContent:s.connected?"No device online":"Connect first"}));
  }
  if(own.some(p=>p.ip===wanted)){$("target").value=wanted;wanted=""}
  $("sendtext").disabled=$("browse").disabled=!own.length;
  options("speedpeer",own.map(p=>[p.ip,label(p)]),s.connected?"No device online":"Connect first");
  $("speedrun").disabled=!own.length||speedRunning;
  const mine=s.peers.filter(p=>p.key&&(!p.access||p.access==="own")).map(p=>[p.key,label(p)]);
  if(s.key)mine.unshift([s.key,s.host+" (this device)"]);
  options("sharedevice",mine,"Connect once to list your devices");
  document.querySelectorAll("[data-action]").forEach(b=>{b.disabled=!(s.connected&&s.peers.some(p=>p.ip===route()[1]&&p.online))});
}

/* stats */
function renderStats(d){
  $("nostats").hidden=d.running;$("statsbody").hidden=!d.running;
  lastStats=d.running?d:null;renderDevice();mapLatency();
  if(!d.running){history_=[];last=null;$("homedown").textContent=$("homeup").textContent="-";sparks();return}
  const now=performance.now()/1000;
  const rx=d.peers.reduce((n,p)=>n+p.rx_bytes,0),tx=d.peers.reduce((n,p)=>n+p.tx_bytes,0);
  if(last&&now>last.t){
    history_.push({down:Math.max(0,(rx-last.rx)/(now-last.t)),up:Math.max(0,(tx-last.tx)/(now-last.t))});
    if(history_.length>HISTORY)history_.shift();
  }
  last={t:now,rx,tx};
  const cur=history_[history_.length-1];
  $("down").textContent=cur?bytes(cur.down)+"/s":"-";
  $("up").textContent=cur?bytes(cur.up)+"/s":"-";
  $("homedown").textContent=$("down").textContent;$("homeup").textContent=$("up").textContent;
  const live=d.peers.filter(p=>p.online&&p.latency_ms>=0);
  $("latency").textContent=live.length?ms(live.reduce((n,p)=>n+p.latency_ms,0)/live.length):"-";
  const sent=d.peers.reduce((n,p)=>n+p.sent,0),lost=d.peers.reduce((n,p)=>n+p.lost,0);
  $("loss").textContent=sent?(100*lost/sent).toFixed(1)+" %":"-";
  $("uptime").textContent=duration(d.uptime_s);
  $("nat").textContent=d.nat||"-";
  $("limiter").textContent=d.limiter_dropped?d.limiter_dropped+" packets dropped by the speed limit.":"";
  sync($("rows"),d.peers,p=>p.ip,()=>el("tr",{},...Array.from({length:6},()=>el("td"))),(tr,p)=>{
    const known=state.peers.find(x=>x.ip===p.ip)||p;
    [label(known),!p.online?"Offline":p.path==="Relay"?"Relay":"Peer to peer",p.online?ms(p.latency_ms):"-",
     p.sent?Math.round(100*p.lost/p.sent)+" %":"-",bytes(p.rx_bytes),bytes(p.tx_bytes)].forEach((v,i)=>set(tr.children[i],v));
  });
  sparks();
  drawChart();
}
function svg(tag,attrs,text){const e=document.createElementNS("http://www.w3.org/2000/svg",tag);for(const k in attrs)e.setAttribute(k,attrs[k]);if(text)e.textContent=text;return e}
const L=62,R=596,T=8,B=150;
const xAt=i=>L+(R-L)*(HISTORY-history_.length+i)/(HISTORY-1);
function drawChart(){
  const max=Math.max(1024,...history_.map(h=>Math.max(h.down,h.up)))*1.15, y=v=>B-(B-T)*v/max;
  const kids=[];
  [0,.5,1].forEach(f=>{kids.push(svg("line",{class:"grid",x1:L,x2:R,y1:y(max*f),y2:y(max*f)}),svg("text",{x:L-6,y:y(max*f)+3,"text-anchor":"end"},bytes(max*f)+"/s"))});
  [["p1","down"],["p2","up"]].forEach(([cls,k])=>{
    if(history_.length>1)kids.push(svg("path",{class:cls,d:history_.map((h,i)=>(i?"L":"M")+xAt(i).toFixed(1)+" "+y(h[k]).toFixed(1)).join("")}))});
  const h=hover!==null&&history_[hover];
  if(h)kids.push(svg("line",{class:"cross",x1:xAt(hover),x2:xAt(hover),y1:T,y2:B}));
  if(history_.length<2)kids.push(svg("text",{x:(L+R)/2,y:(T+B)/2,"text-anchor":"middle"},"Collecting data..."));
  $("chart").replaceChildren(...kids);
  $("readout").textContent=h?(2*(history_.length-1-hover))+" s ago · Download "+bytes(h.down)+"/s · Upload "+bytes(h.up)+"/s":"Hover the chart for values.";
}
$("chart").onmousemove=e=>{
  const box=$("chart").getBoundingClientRect(),x=(e.clientX-box.left)*600/box.width;
  const i=Math.round((x-L)/(R-L)*(HISTORY-1))-(HISTORY-history_.length);
  hover=history_.length?Math.min(history_.length-1,Math.max(0,i)):null;drawChart();
};
$("chart").onmouseleave=()=>{hover=null;drawChart()};

/* files */
function sendRow(label){
  const bar=el("progress",{max:1,value:0}),note=el("span",{className:"mute",textContent:"Sending"});
  $("outbox").prepend(el("li",{},el("span",{className:"grow",textContent:label}),bar,note));
  return {bar,note};
}
function sendFile(file){
  const peer=$("target").value;
  if(!peer)return fail(new Error("Choose an online device first."));
  const row=sendRow(file.name),x=new XMLHttpRequest();
  x.open("POST","/api/send?peer="+encodeURIComponent(peer)+"&name="+encodeURIComponent(file.name));
  x.setRequestHeader("X-Burrow-Token",token);
  x.upload.onprogress=e=>{if(e.lengthComputable)row.bar.value=e.loaded/e.total};
  x.onload=()=>{let d={};try{d=JSON.parse(x.responseText)}catch(e){}
    row.bar.value=1;row.note.textContent=x.status===200?"Sent":d.error||"Failed";row.note.className=x.status===200?"mute":"err"};
  x.onerror=()=>{row.note.textContent="Failed";row.note.className="err"};
  x.send(file);
}
async function sendText(text){
  const peer=$("target").value;
  if(!peer)return fail(new Error("Choose an online device first."));
  const row=sendRow("Text: "+text.slice(0,60));
  try{await api("/api/clip",{peer,text});row.bar.value=1;row.note.textContent="Sent";return true}
  catch(e){row.note.textContent=e.message;row.note.className="err"}
}
$("browse").onclick=()=>$("picker").click();
$("picker").onchange=()=>{[...$("picker").files].forEach(sendFile);$("picker").value=""};
$("sendtext").onclick=async()=>{const t=$("text").value;if(t&&await sendText(t))$("text").value=""};
// A file dropped outside the box must not replace the app with the file.
addEventListener("dragover",e=>{e.preventDefault();$("drop").classList.toggle("over",$("drop").contains(e.target))});
addEventListener("drop",e=>{e.preventDefault();$("drop").classList.remove("over");if($("drop").contains(e.target))[...e.dataTransfer.files].forEach(sendFile)});
addEventListener("paste",e=>{
  if(page()!=="files"||!state||!state.signed_in||/^(INPUT|TEXTAREA)$/.test(e.target.tagName))return;
  const files=[...e.clipboardData.files],text=e.clipboardData.getData("text");
  e.preventDefault();
  if(files.length)files.forEach(sendFile);else if(text)sendText(text);
});
async function loadInbox(){
  try{
    const d=await api("/api/inbox");
    $("inboxdir").textContent=d.dir;
    const files=d.files.length?d.files:[{none:true,name:""}];
    sync($("inbox"),files,f=>f.name+f.size,f=>{
      if(f.none)return el("li",{className:"mute",textContent:"Nothing received yet. Files sent to this device appear here."});
      const li=el("li",{},el("div",{className:"grow",title:f.name},f.name,el("div",{className:"mute",textContent:bytes(f.size)+" \u00b7 "+new Date(f.time).toLocaleString()})));
      if(/^clipboard-.*\.txt$/.test(f.name)){
        const b=el("button",{textContent:"Copy text"});
        b.onclick=async()=>{try{copyText(b,(await api("/api/clip?name="+encodeURIComponent(f.name))).text)}catch(e){fail(e)}};
        li.append(b);
      }
      return li},()=>{});
  }catch(e){fail(e)}
}
$("openinbox").onclick=()=>api("/api/inbox/open",{}).catch(fail);

/* refill a select only when its choices change, so an open list stays open */
function options(id,pairs,empty){
  const sel=$(id),sig=JSON.stringify([pairs,empty]);
  if(sel.dataset.sig===sig)return;
  const chosen=sel.value;sel.dataset.sig=sig;
  sel.replaceChildren(...(pairs.length?pairs:[["",empty]]).map(([value,textContent])=>el("option",{value,textContent})));
  if(pairs.some(p=>p[0]===chosen))sel.value=chosen;
}

/* device actions */
document.querySelectorAll("[data-action]").forEach(b=>{b.onclick=async()=>{
  actionError="";error("");
  try{await api("/api/action",{kind:b.dataset.action,peer:route()[1],user:$("sshuser").value})}catch(e){fail(e)}
}});

/* sharing */
function shareRows(id,rows,mine){
  $(id).replaceChildren(...rows.map(r=>{
    const until=r.expires_at&&!r.expires_at.startsWith("0001")?"until "+new Date(r.expires_at).toLocaleString():"until removed";
    const b=el("button",{textContent:mine?"Remove":"Decline"});
    b.onclick=async()=>{try{fillShares(await api("/api/unshare",{id:r.id}))}catch(e){fail(e)}};
    return el("li",{},el("div",{className:"grow"},(r.device_name||"Device")+(mine?" with "+r.grantee_email:" from "+r.owner_email),
      el("div",{className:"mute",textContent:r.ports+" \u00b7 "+until})),b)}));
  if(!rows.length)$(id).append(el("li",{className:"mute",textContent:mine?"You are not sharing anything yet. Use the form above.":"Nobody has shared a device with you."}));
}
function fillShares(d){shareRows("owned",d.owned,true);shareRows("received",d.received,false)}
async function loadShares(){try{fillShares(await api("/api/shares"))}catch(e){fail(e)}}
$("sharewhat").onchange=()=>{$("shareports").hidden=$("sharewhat").value!==""};
$("shareform").onsubmit=async e=>{
  e.preventDefault();actionError="";error("");$("shared").textContent="";
  const ports=$("sharewhat").value||$("shareports").value;
  if(ports==="all"&&!await ask("Let your friend reach every port on this device?"))return;
  try{fillShares(await api("/api/shares",{device:$("sharedevice").value,email:$("shareemail").value,ports,hours:+$("sharehours").value}));
    toast("Shared. It appears on their device in a few seconds.")}
  catch(e){fail(e)}
};

/* speed test */
let speedRunning=false,speedTimer=0;
function fillSpeed(d){
  speedRunning=d.running;clearTimeout(speedTimer);
  $("speedrun").textContent=d.running?"Testing...":"Start test";$("speedrun").disabled=d.running||!$("speedpeer").value;
  $("capacity").textContent=d.capacity?(d.at_least?"At least ":"")+d.capacity.toFixed(1)+" Mbit/s":"-";
  $("bitrate").textContent=d.bitrate?d.bitrate.toFixed(1)+" Mbit/s":"-";
  $("speederr").textContent=d.error;
  const none=!d.running&&!d.steps.length&&!d.error;
  $("nospeed").hidden=!none;$("speedtiles").hidden=$("speedsteps").hidden=!d.steps.length;
  sync($("speedrows"),d.steps,(_,i)=>i,()=>el("tr",{},...Array.from({length:4},()=>el("td"))),(tr,x)=>{
    [x.offered.toFixed(1)+" Mbit/s",x.delivered.toFixed(1)+" Mbit/s",(100*x.loss).toFixed(1)+" %",x.delay_ms+" ms"].forEach((v,i)=>set(tr.children[i],v))});
  if(d.running)speedTimer=setTimeout(loadSpeed,1000);
}
async function loadSpeed(){try{fillSpeed(await api("/api/speed"))}catch(e){fail(e)}}
$("speedrun").onclick=async()=>{
  actionError="";error("");$("speedrun").disabled=true;
  try{fillSpeed(await api("/api/speed",{peer:$("speedpeer").value}))}catch(e){fail(e);$("speedrun").disabled=false}
};

/* diagnostics */
async function loadDiagnostics(){
  $("recheck").disabled=true;
  try{
    const d=await api("/api/diagnostics");
    $("checks").replaceChildren(...d.checks.map(c=>el("li",{},el("span",{className:"badge "+c.state,textContent:c.state==="ok"?"OK":c.state==="warn"?"Check":"Problem"}),
      el("div",{className:"grow"},c.name,el("div",{className:"mute",textContent:c.detail})))));
    $("log").textContent=d.log||"No log yet. It is written when you connect from this window.";
  }catch(e){fail(e)}
  $("recheck").disabled=false;
}
$("recheck").onclick=loadDiagnostics;
$("bugreport").onclick=async()=>{
  $("bugpath").textContent="Saving...";
  try{$("bugpath").textContent="Saved to "+(await api("/api/bugreport",{})).path}catch(e){$("bugpath").textContent="";fail(e)}
};

/* settings */
$("savelimit").onclick=async()=>{
  actionError="";error("");$("limitsaved").textContent="";
  try{fillSettings(await api("/api/limit",{mbit:+$("limit").value||0,auto:$("autoshape").checked}));toast("Saved")}
  catch(e){fail(e)}
};
function fillSettings(s){
  markTheme(s.theme);
  $("limit").value=s.egress_mbit;$("autoshape").checked=s.auto_shape;
  $("failover").hidden=!s.failover_supported;
  ["link1","link2"].forEach((id,i)=>{
    const names=[...new Set([...s.interfaces,...s.links])];
    $(id).replaceChildren(el("option",{value:"",textContent:"None"}),...names.map(n=>el("option",{value:n,textContent:n})));
    $(id).value=s.links[i]||"";
  });
}
async function loadSettings(){try{fillSettings(await api("/api/settings"))}catch(e){fail(e)}}
let theme="";
function markTheme(t){theme=t;document.querySelectorAll("#themes button").forEach(b=>b.setAttribute("aria-checked",b.dataset.id===t))}
$("themes").append(...THEMES.map(([id,name])=>{
  const b=el("button",{type:"button",role:"radio",className:"swatch"},el("span",{className:"chip"},el("i",{}),el("i",{}),el("i",{})),name);
  b.dataset.id=id;b.firstChild.dataset.theme=id||"auto";
  b.onclick=async()=>{markTheme(id);applyTheme(id);if(state)state.theme=id;try{await api("/api/settings",{theme:id})}catch(e){fail(e)}};
  return b}));
$("savelinks").onclick=async()=>{
  actionError="";error("");$("saved").textContent="";
  try{fillSettings(await api("/api/settings",{theme,links:[$("link1").value,$("link2").value].filter(Boolean)}));toast("Saved")}
  catch(e){fail(e)}
};
$("logout").onclick=()=>act("/api/logout");
$("delete").onsubmit=async e=>{e.preventDefault();await act("/api/delete-account",{password:$("delpass").value});$("delete").reset()};

/* sign in */
const toggle=()=>act(state.connected?"/api/disconnect":"/api/connect");
$("power").onclick=$("statsconnect").onclick=toggle;
$("rename").onsubmit=async e=>{
  e.preventDefault();
  const p=state.peers.find(x=>x.ip===route()[1]);
  if(!p)return;
  try{peersShown=targetsShown="";render(await api("/api/rename",{device:p.key,name:$("alias").value}));toast("Saved")}catch(err){fail(err)}
};
$("search").oninput=()=>{if(state)render(state)};
$("dhost").onclick=()=>copyText($("dhost"),$("dhost").textContent);
$("dip").onclick=()=>copyText($("dip"),route()[1]);
$("dsend").onclick=()=>{wanted=route()[1];location.hash="files"};
$("toggle").onclick=toggle;
$("myip").onclick=()=>{if(state.ip)copyText($("myip"),state.ip)};
$("mode").onclick=()=>{registering=!registering;$("name").hidden=!registering;$("name").required=registering;
  $("submit").textContent=registering?"Create account":"Sign in";$("mode").textContent=registering?"I already have an account":"Create an account"};
$("login").onsubmit=async e=>{e.preventDefault();
  $("submit").disabled=true;
  await act("/api/login",{name:$("name").value,email:$("email").value,password:$("password").value,register:registering});
  $("submit").disabled=false;
  if(!actionError)$("password").value=""};
addEventListener("hashchange",()=>{if(state&&state.signed_in)showPage()});

let ticks=0;
// tell the program the window is closing (a reload cancels it with its next request)
addEventListener("pagehide",()=>{if(token)fetch("/api/bye",{method:"POST",headers:{"X-Burrow-Token":token},keepalive:true}).catch(()=>{})});
const LOST="This window lost contact with Burrow. Close it and open Burrow again.";
async function poll(){
  try{
    const s=await api("/api/state");render(s);if(!s.signed_in)error(actionError||s.error);
    if(s.signed_in){
      renderStats(await api("/api/stats"));
      if(page()==="files"&&ticks%3===0)loadInbox();
    }
  }catch(e){
    const msg=e instanceof TypeError?LOST:e.message; // TypeError: the request never arrived
    if(state&&state.signed_in)toast(msg,true);else error(msg)}
  ticks++;setTimeout(poll,2000);
}
// Size the window to the screen it is on (screen values already include display
// scaling). Only once, so a maximized or resized window is left alone.
function fitWindow(){
  try{if(sessionStorage.getItem("sized"))return;sessionStorage.setItem("sized","1")}catch(e){}
  const w=Math.min(1180,Math.round(screen.availWidth*.9)),h=Math.min(800,Math.round(screen.availHeight*.88));
  resizeTo(w,h);moveTo((screen.availWidth-w)/2,(screen.availHeight-h)/2);
}
(async()=>{
  fitWindow();
  const code=PAGES.includes(route()[0])?"":location.hash.slice(1);
  try{token=sessionStorage.getItem("t")||""}catch(e){}
  if(code){history.replaceState(null,"","/");
    try{token=(await api("/api/session",{code})).token;sessionStorage.setItem("t",token)}catch(e){}}
  poll();
})();
