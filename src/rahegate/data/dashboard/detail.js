function pair(key,value){return el("div","",el("small","",key),el("strong","",value??"N/A"));}
function openDetail(f,trigger){
  lastTrigger=trigger;
  document.getElementById("detail-title").textContent=f.title;
  const b=document.getElementById("detail-body");
  const assessment=f.triage, p=f.plan;
  const children=[el("div","",chip(f.severity)," ",chip(f.status)," ",chip(assessment.priority)),el("p","",f.description),
    el("div","detail-grid",pair("Resource",f.resource_id),pair("Control",f.control_id),pair("Account",f.account_id),pair("Region",f.region),pair("Origin",f.origin),pair("Observations",f.observations),pair("First observed",formatDate(f.first_seen)),pair("Last observed",formatDate(f.last_seen))),
    el("h3","","Observed evidence"),el("pre","",JSON.stringify(f.evidence,null,2)),
    el("h3","","Deterministic triage"),el("p","",assessment.recommended_owner+" · "+assessment.runbook),el("pre","",assessment.investigation_steps),el("p","",assessment.disclaimer),
    el("h3","","Remediation proposal"),el("p","",p.supported?(p.proposed_action||"Supported"):f.status==="RESOLVED"&&f.approval&&assessment.automation_eligible?"Previously remediated; inspect recorded outcome below.":"No automated action available for this finding in its current state."),assessment.automation_eligible&&p.potential_impact?el("p","",p.potential_impact):null,
    el("div","detail-grid",pair("Local approval",f.approval?(f.approval.used?"Consumed":"Recorded"):"None"),pair("Resolved at",formatDate(f.resolved_at)),pair("Review disposition",f.review?f.review.verdict:"Not reviewed"),pair("Action permitted here","No")),
    el("h3","","Related audit events"),auditTable(data.audit.filter(a=>a.payload.id===f.id||a.payload.finding_id===f.id))];
  b.replaceChildren(...children);dialog.showModal();document.getElementById("close-detail").focus();
}
document.getElementById("close-detail").addEventListener("click",()=>dialog.close());
dialog.addEventListener("close",()=>{if(lastTrigger)lastTrigger.focus();});
