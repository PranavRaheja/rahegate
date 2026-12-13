function overview() {
  const openHigh=data.findings.filter(f=>f.status==="OPEN"&&["CRITICAL","HIGH"].includes(f.severity)).length;
  const bars=el("div","panel-body",order.map(s=>{
    const n=m.by_severity[s]||0, fill=el("div","bar-fill "+s.toLowerCase());
    fill.style.width=(100*n/Math.max(1,m.total_findings))+"%";
    return el("div","bar-row",el("span","category",s[0]+s.slice(1).toLowerCase()),el("div","bar-track",fill),el("span","bar-number",n));
  }));
  return [heading("Security overview","Review posture findings, remediation outcomes and audit integrity."),
    isDemo?notice("Synthetic demonstration. Findings and remediation results come from the local fixture pipeline; no AWS resources were modified."):notice("Read-only local database snapshot. Review sensitive evidence before sharing this file."),
    el("div","cards",metric("Open findings",m.open_findings,m.total_findings+" total findings"),metric("High / critical open",openHigh,"Requires analyst attention"),metric("Verified resolved",m.resolved_findings,"Recorded resolution state",true),metric("Audit events",m.audit_events,data.audit_valid?"Hash chain verified":"Hash chain invalid",data.audit_valid)),
    el("div","grid-two",panel("Severity distribution","All recorded findings",bars),panel("Authorization & evidence","Read-only visibility",el("div","panel-body signals",signal("✓","Audit integrity",data.audit_valid?"Local hash chain validated":"Integrity check failed"),signal("+","Remediation results",m.remediation_successes+" successful · "+m.remediation_failures+" failed"),signal("○","Investigation",m.rule_based_triage_runs+" recorded rule-based triage runs · no live AI claim")))),
    panel("Finding inventory","Open issues first, ordered by severity",findingTable(sortFindings(data.findings).slice(0,8)),button("View all findings →","linkbutton",()=>navigate("findings")))];
}
