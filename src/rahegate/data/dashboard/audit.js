function auditTable(items) {
  return table(["Sequence","Event","Recorded at","Evidence"],items.map(a=>{
    const details=el("details","audit-detail",el("summary","","View payload"),el("pre","",JSON.stringify(a.payload,null,2)),el("p","mono","Hash: "+a.hash));
    return el("tr","",el("td","mono",a.sequence),el("td","mono",a.event),el("td","",formatDate(a.created_at)),el("td","",details));
  }));
}
function auditPage(){
  const result=el("div","");let q="";
  const search=Object.assign(el("input",""),{type:"search",placeholder:"Search event or evidence…"});search.setAttribute("aria-label","Search audit events");
  function update(){result.replaceChildren(auditTable(data.audit.filter(a=>[a.event,JSON.stringify(a.payload),a.sequence].some(v=>String(v).toLowerCase().includes(q)))));}
  search.addEventListener("input",()=>{q=search.value.toLowerCase().trim();update();});update();
  return [heading("Audit trail","Inspect the recorded sequence and payload of security operations."),notice(data.audit_valid?"Local hash chain validated. This is tamper-evident, not immutable cloud storage.":"Hash chain validation failed. Do not rely on this audit snapshot.",!data.audit_valid),el("section","panel",el("div","controls",search,el("span","count",data.audit.length+" events")),result)];
}
