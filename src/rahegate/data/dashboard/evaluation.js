function evaluationPage(){
  const b=data.benchmark;
  if(!b) return [heading("Evaluation","Detection validation"),notice("No benchmark is attached to this snapshot. Run rahegate benchmark or the local demo.")];
  const pct=n=>n===null?"N/A":(n*100).toFixed(1)+"%";
  const pairs=list=>list.length?list.map(pair=>pair.join(" · ")).join("\n"):"None";
  const rows=b.cases.map(c=>el("tr","",el("td","",c.name),el("td","",c.kind),el("td","mono pair-list",pairs(c.expected)),el("td","mono pair-list",pairs(c.observed)),el("td","",chip(c.passed?"PASS":"FAIL"))));
  return [heading("Detection evaluation","Reproducible, labeled posture scenarios"),notice(b.scope),
    el("div","cards",metric("Scenarios passed",b.passed+"/"+b.scenario_count,b.negative_cases+" negative scenarios",b.passed===b.scenario_count),metric("Precision",pct(b.precision),b.false_positives+" false positive pairs",b.false_positives===0),metric("Recall",pct(b.recall),b.false_negatives+" missed pairs",b.false_negatives===0),metric("p95 detector latency",b.p95_ms+" ms",b.timed_evaluations+" timed evaluations")),
    el("div","grid-two",panel("Detection outcomes","Exact control/resource pair matching",el("div","panel-body signals",signal("✓","True positives",b.true_positives+" expected finding pairs detected"),signal("-","False positives",b.false_positives+" unexpected pairs"),signal("-","False negatives",b.false_negatives+" missing pairs"))),panel("Performance","Local Python detector only",el("div","panel-body signals",signal("•","Median latency",b.p50_ms+" ms"),signal("•","Evaluations / second",b.detector_evaluations_per_second+" detector calls"),signal("•","Repetitions",b.repetitions_per_case+" per scenario")))),
    panel("Scenario results","Expected vs observed findings",table(["Scenario","Type","Expected","Observed","Result"],rows))];
}
