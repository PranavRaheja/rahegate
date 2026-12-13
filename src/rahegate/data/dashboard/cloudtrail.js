function cloudtrailPage(){
  const c=data.cloudtrail;
  const intro=heading("CloudTrail analytics","Offline management-event triage, separate from resource posture findings.");
  if(!c)return [intro,notice("This snapshot has no CloudTrail batch. Run the synthetic demo or analyze a local log using the CLI.")];
  const rows=c.alerts.map(a=>{
    const details=el("details","audit-detail",el("summary","","Event references"),el("pre","",JSON.stringify({event_ids:a.event_ids,event_names:a.event_names,regions:a.regions,reason:a.reason},null,2)));
    return el("tr","",el("td","",a.rule,el("span","subline",a.reason)),el("td","",chip(a.severity)),el("td","mono",a.actor),el("td","",formatDate(a.first_seen)),el("td","",details));
  });
  const e=c.evaluation;
  return [intro,notice(c.scope),el("div","cards",metric("Records received",c.records_received,"Input batch"),metric("Unique events",c.unique_events,c.duplicates+" duplicate records excluded"),metric("Triage alerts",c.alert_count,"No automatic remediation"),metric("Invalid records",c.invalid,c.ignored+" non-management or unsupported records ignored",c.invalid===0)),
    ...(e?[panel("Labeled fixture evaluation",e.scope,el("div","panel-body signals",signal("✓","Expected alert groups matched",e.true_positives+"/"+e.expected_alerts),signal("-","False positives / false negatives",e.false_positives+" / "+e.false_negatives))),el("div","",el("br",""))]:[]),
    panel("Investigation queue","Expandable event IDs and evidence; no cloud actions.",table(["Rule","Severity","Actor","First observed","Evidence"],rows))];
}
