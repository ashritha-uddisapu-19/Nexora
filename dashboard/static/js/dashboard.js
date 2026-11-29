const colors=["#35e9f4","#b18cff","#ffae5d","#579aff","#ff79d8","#4de5b1","#ff6681"];
const charts={};
const fmt=n=>Number(n||0).toLocaleString("en-IN");
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const base={responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false},tooltip:{backgroundColor:"#13233a",borderColor:"#35e9f455",borderWidth:1,titleColor:"#fff",bodyColor:"#b8c9df"}},scales:{x:{grid:{color:"#9bb5dc12"},ticks:{color:"#8499b7",font:{size:9},maxRotation:0}},y:{beginAtZero:true,grid:{color:"#9bb5dc12"},ticks:{color:"#8499b7",font:{size:9},precision:0}}}};
function chart(id,type,labels,values,extra={}){if(charts[id])charts[id].destroy();const el=document.getElementById(id);if(!el)return;charts[id]=new Chart(el,{type,data:{labels,datasets:[{data:values,backgroundColor:type==="line"?"#35e9f422":colors,borderColor:type==="line"?"#35e9f4":undefined,borderWidth:type==="line"?2:2,borderRadius:5,fill:type==="line",tension:.35,pointRadius:3,pointBackgroundColor:"#b18cff",...extra}]},options:type==="doughnut"?{responsive:true,maintainAspectRatio:false,cutout:"68%",plugins:{legend:{display:false},tooltip:base.plugins.tooltip}}:base});}
function empty(id,msg){const el=document.getElementById(id);if(el)el.parentElement.innerHTML=`<div class="empty">${esc(msg)}</div>`;}
function render(d){
 document.getElementById("total").textContent=fmt(d.total);document.getElementById("alerts").textContent=fmt(d.alerts);document.getElementById("blocked").textContent=fmt(d.blocked);document.getElementById("sources").textContent=fmt(d.source_count);
 document.getElementById("data-file").textContent=d.data_file;document.getElementById("featureStatus").textContent=d.feature_status;document.getElementById("incidentCount").textContent=fmt(d.incidents.length);document.getElementById("uncorrelated").textContent=fmt(d.uncorrelated);document.getElementById("updated").textContent="Updated "+new Date().toLocaleTimeString();
 if(d.time_labels.length)chart("activity","line",d.time_labels,d.time_values);else empty("activity","No parseable timestamps available.");
 if(d.source_labels.length){chart("sourceChart","doughnut",d.source_labels,d.source_values);document.getElementById("sourceLegend").innerHTML=d.source_labels.map((x,i)=>`<span><i style="background:${colors[i%colors.length]}"></i>${esc(x)} <b>${fmt(d.source_values[i])}</b></span>`).join("");}else empty("sourceChart","No source data.");
 if(d.severity_labels.length)chart("severity","bar",d.severity_labels,d.severity_values);else empty("severity","No severity values in alert records.");
 if(d.ip_labels.length)chart("ips","bar",d.ip_labels,d.ip_values,{backgroundColor:"#b18cff"});else empty("ips","No source IPs available.");
 if(d.action_labels.length)chart("actions","doughnut",d.action_labels,d.action_values);else empty("actions","No action values available.");
 document.getElementById("incidentRows").innerHTML=d.incidents.length?d.incidents.map(x=>`<tr><td class="id">${esc(x.incident_id)}</td><td>${esc(x.source)}</td><td>${fmt(x.alert_count)}</td></tr>`).join(""):'<tr><td colspan="3" class="empty">No source-IP groups available.</td></tr>';
 document.getElementById("eventRows").innerHTML=d.recent.length?d.recent.map(x=>`<tr data-search="${esc(Object.values(x).join(" ").toLowerCase())}"><td>${esc(x.timestamp)}</td><td>${esc(x.source)}</td><td>${esc(x.event_type)}</td><td>${esc(x.src_ip)}</td><td><span class="severity">${esc(x.severity)}</span></td><td class="detail" title="${esc(x.message)}">${esc(x.message)}</td></tr>`).join(""):'<tr><td colspan="6" class="empty">No processed events.</td></tr>';
}
async function load(){try{const r=await fetch("/api/dashboard",{cache:"no-store"});if(!r.ok)throw Error("API "+r.status);render(await r.json());}catch(e){console.error(e);document.getElementById("data-file").textContent="Unable to load dataset";toast("Could not load data. Check the Flask terminal.");}}
function toast(msg){const t=document.getElementById("toast");t.textContent=msg;t.classList.add("show");setTimeout(()=>t.classList.remove("show"),2800);}
document.getElementById("refresh").addEventListener("click",load);
document.getElementById("search").addEventListener("input",e=>{const q=e.target.value.toLowerCase();document.querySelectorAll("#eventRows tr[data-search]").forEach(row=>row.style.display=row.dataset.search.includes(q)?"":"none");});
load();
