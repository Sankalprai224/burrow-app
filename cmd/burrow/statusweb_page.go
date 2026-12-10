package main

const statusPageHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Burrow status</title>
<style>
:root{--bg:#f6f7f9;--fg:#1b1f24;--mute:#667085;--card:#fff;--line:#e3e6eb;--ok:#15803d;--warn:#b45309;--bad:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#0f1216;--fg:#e6e9ee;--mute:#8b94a3;--card:#171b21;--line:#262c35;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171}}
body{margin:0;padding:16px;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
h1{font-size:18px;margin:0 0 12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;margin-bottom:12px;overflow-x:auto}
.kv{display:flex;flex-wrap:wrap;gap:6px 24px}.kv div span{color:var(--mute);margin-right:6px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mute);font-weight:500}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.mono{font-family:ui-monospace,monospace}.hist{display:flex;gap:2px;height:14px;align-items:stretch}
.hist i{width:6px;border-radius:2px;background:var(--mute)}.hist i.ok{background:var(--ok)}.hist i.warn{background:var(--warn)}.hist i.bad{background:var(--bad)}
</style></head><body>
<h1>Burrow status <span id="conn" class="mono"></span></h1>
<div class="card kv" id="self"></div>
<div class="card"><table><thead><tr><th>Peer</th><th>Access</th><th>Transport</th><th>Status</th><th>Handshake</th><th>Rx</th><th>Tx</th><th>Recent</th></tr></thead><tbody id="peers"></tbody></table></div>
<div class="card" id="extras" hidden></div>
<script>
"use strict";
var prev={},hist={},HN=30;
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function bytes(n){var u=["B","KB","MB","GB","TB"],i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]}
function rate(n){return bytes(n)+"/s"}
function cls(s){s=s||"";return s.indexOf("HEALTHY")==0?"ok":s=="DEGRADED"?"warn":"bad"}
function age(s){return s<0?"never":s<120?s+"s ago":Math.round(s/60)+"m ago"}
function render(d){
  var t=Date.parse(d.now)/1000;
  document.getElementById("self").innerHTML=
   [["Status",d.status],["Overlay IP",d.overlay_ip],["Interface",d.interface],["NAT",d.nat_type],["Relay",d.relay_connected?"connected":"down"],["Control",d.control_ok?"ok":"down"],["Active peers",d.active_peers]]
   .map(function(p){return "<div><span>"+p[0]+"</span>"+esc(p[1])+"</div>"}).join("");
  var rows=(d.peers||[]).map(function(p){
    var k=p.public_key,o=prev[k],rx="-",tx="-";
    if(o&&t>o.t){rx=rate(Math.max(0,(p.rx_bytes-o.rx)/(t-o.t)));tx=rate(Math.max(0,(p.tx_bytes-o.tx)/(t-o.t)))}
    prev[k]={t:t,rx:p.rx_bytes,tx:p.tx_bytes};
    var h=hist[k]=(hist[k]||[]);h.push(cls(p.status));if(h.length>HN)h.shift();
    return "<tr><td>"+esc(p.name||p.overlay_ip)+(p.name?" <span class='mono' style='color:var(--mute)'>"+esc(p.overlay_ip)+"</span>":"")+"</td><td>"+esc(p.access||"own")+"</td><td>"+esc(p.transport)+"</td><td class='"+cls(p.status)+"'>"+esc(p.status)+"</td><td>"+age(p.last_handshake_age_s)+"</td><td>"+rx+" <small>("+bytes(p.rx_bytes)+")</small></td><td>"+tx+" <small>("+bytes(p.tx_bytes)+")</small></td><td><div class='hist'>"+h.map(function(c){return "<i class='"+c+"'></i>"}).join("")+"</div></td></tr>";
  });
  document.getElementById("peers").innerHTML=rows.join("")||"<tr><td colspan=8>No peers</td></tr>";
  var ex=d.extras||{},names=Object.keys(ex),el=document.getElementById("extras");
  el.hidden=!names.length;
  el.innerHTML=names.map(function(n){return "<div><span style='color:var(--mute)'>"+esc(n)+"</span> <span class='mono'>"+esc(JSON.stringify(ex[n]))+"</span></div>"}).join("");
}
function poll(){
  fetch("/api/status",{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(d){
    document.getElementById("conn").textContent="";render(d)}).catch(function(){document.getElementById("conn").textContent="(client unreachable)"});
}
poll();setInterval(poll,2000);
</script></body></html>`
