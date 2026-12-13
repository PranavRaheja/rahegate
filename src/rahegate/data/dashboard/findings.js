function select(label,options,current,onChange){const s=el("select","",options.map(v=>Object.assign(el("option","",v==="ALL"?"All "+label.toLowerCase():v),{value:v})));s.value=current;s.setAttribute("aria-label",label);s.addEventListener("change",()=>onChange(s.value));return s;}
function findingsPage(){
  const result=el("div","");const counter=el("span","count");
  function update(){
    const q=state.search.trim().toLowerCase();
    const filtered=sortFindings(data.findings.filter(f=>(state.severity==="ALL"||f.severity===state.severity)&&(state.status==="ALL"||f.status===state.status)&&(state.account==="ALL"||f.account_id===state.account)&&(!q||[f.title,f.control_id,f.resource_id,f.region,f.account_id].some(x=>String(x).toLowerCase().includes(q)))));
    counter.textContent=filtered.length+" of "+data.findings.length+" findings";
    result.replaceChildren(findingTable(filtered));
  }
  const search=Object.assign(el("input",""),{type:"search",placeholder:"Search rule, resource, region…",value:state.search});search.setAttribute("aria-label","Search findings");search.addEventListener("input",()=>{state.search=search.value;update();});
  const severity=select("Severities",["ALL",...order],state.severity,v=>{state.severity=v;update();});
  const status=select("Statuses",["ALL","OPEN","RESOLVED"],state.status,v=>{state.status=v;update();});
  const accounts=select("Accounts",["ALL",...new Set(data.findings.map(f=>f.account_id))],state.account,v=>{state.account=v;update();});
  const reset=button("Reset","action-btn",()=>{state.search="";state.severity=state.status=state.account="ALL";search.value="";severity.value=status.value=accounts.value="ALL";update();});
  update();return [heading("Findings","Search and review the evidence behind each security finding."),el("section","panel",el("div","controls",search,severity,status,accounts,reset,counter),result)];
}
