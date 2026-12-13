const API = "";
const KEY = "PG-ZxqaDh0ScV9X0ED6RSYc1IP2_qU6giVLKnwOKMX4vFE";
const headers = {"Content-Type":"application/json","X-API-Key":KEY};
async function api(path, options={}) {
const r = await fetch(API+path,{...options,headers:{...headers,...(options.headers||{})}});
if(!r.ok) throw new Error((await r.json().catch(()=>({detail:r.statusText}))).detail||"Request failed");
return r.json();
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
async function refresh(){
try{
const [s,v,l,reports]=await Promise.all([api("/api/stats"),api("/api/verdicts?limit=8"),api("/api/lists"),api("/api/reports")]);
document.querySelector("#total").textContent=s.total;
  document.querySelector("#phishing").textContent=s.phishing;
document.querySelector("#legitimate").textContent=s.legitimate;
document.querySelector("#version").textContent=s.model_version;
  document.querySelector("#verdictRows").innerHTML=v.length?v.map(x=>`<tr><td title="${esc(x.url)}">${esc(x.url)}</td><td><span class="pill ${x.verdict}">${x.verdict.toUpperCase()}</span></td><td>${new Date(x.created_at).toLocaleString()}</td></tr>`).join(""):`<tr><td colspan="3" class="empty">No verdicts yet. Inspect a URL to begin.</td></tr>`;
document.querySelector("#listRows").innerHTML=l.length?l.map(x=>`<div class="listitem"><span>${esc(x.domain)} <span class="pill ${x.list_type==='block'?'phishing':'legitimate'}">${x.list_type}</span></span><button data-delete="${x.id}" aria-label="Delete list entry">✕</button></div>`).join(""):"<p class='empty'>No list entries.</p>";
    document.querySelector("#reportRows").innerHTML=reports.length?reports.map(x=>`<div class="reportitem">${esc(x.url)}<small>${esc(x.reason)} · ${new Date(x.created_at).toLocaleString()}</small></div>`).join(""):"No reports submitted.";
}catch(e){console.error(e);document.querySelector("#reportRows").textContent="Could not load admin data: "+e.message;}
}
document.querySelector("#checkForm").addEventListener("submit",async e=>{
  e.preventDefault();const box=document.querySelector("#checkResult");box.className="result";box.textContent="Analyzing URL…";
  try{const d=await api("/api/check",{method:"POST",body:JSON.stringify({url:document.querySelector("#urlInput").value,source:"admin-dashboard"})});
box.className="result "+(d.verdict==="phishing"?"bad":"good");
box.innerHTML=`<b>${d.verdict==="phishing"?"⚠ PHISHING INDICATORS DETECTED":"✓ No high-risk pattern detected"}</b><br>Confidence: ${(d.confidence*100).toFixed(1)}% · Override: ${esc(d.override||"none")}<ul>${d.reasons.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>`;
refresh();
  }catch(err){box.textContent="Check failed: "+err.message;}
});
document.querySelector("#listForm").addEventListener("submit",async e=>{
  e.preventDefault();try{await api("/api/lists",{method:"POST",body:JSON.stringify({domain:document.querySelector("#domainInput").value,list_type:document.querySelector("#listType").value,note:"Added from admin dashboard"})});document.querySelector("#domainInput").value="";refresh();}catch(err){alert(err.message);}
});
document.querySelector("#listRows").addEventListener("click",async e=>{const id=e.target.dataset.delete;if(id){try{await api("/api/lists/"+id,{method:"DELETE"});refresh();}catch(err){alert(err.message);}}});
document.querySelector("#refresh").addEventListener("click",refresh);
document.querySelector("#viewAll").addEventListener("click",refresh);
refresh();
