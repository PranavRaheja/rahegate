function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
function button(text, cls, fn) { const b=el("button",cls,text);b.type="button";b.addEventListener("click",fn);return b; }
function chip(value) {
  const key = String(value).toLowerCase();
  const safe = [...order.map(x=>x.toLowerCase()),"resolved","open","success","pass","fail"].includes(key) ? key : "";
  return el("span","chip"+(safe?" chip-"+safe:""),String(value).replaceAll("_"," "));
}
function heading(title, subtitle) { return el("div","heading",el("div","",el("h1","",title),el("p","",subtitle)),el("div","timestamp","Snapshot generated",el("br",""),formatDate(data.generated_at))); }
function formatDate(value) { if(!value) return "N/A"; const d=new Date(value);return Number.isNaN(d.getTime())?String(value):d.toISOString().replace("T"," ").slice(0,19)+" UTC"; }
function metric(label,value,detail,good=false) { return el("div","metric",el("div","metric-label",label),el("div","metric-value"+(good?" green":""),value),el("div","metric-detail",detail)); }
function panel(title, subtitle, body, action=null) { return el("section","panel",el("div","panel-head",el("div","",el("h2","",title),subtitle?el("small","",subtitle):null),action),body); }
function notice(text,warn=false) {return el("div","notice"+(warn?" warn":""),text);}
function table(headers, rows) {
  return el("div","tablewrap",el("table","",el("thead","",el("tr","",headers.map(h=>el("th","",h)))),el("tbody","",rows.length?rows:el("tr","",Object.assign(el("td","empty","No matching records."),{colSpan:headers.length})))));
}
function findingLink(f) {
  return button(f.title,"finding-link",e=>openDetail(f,e.currentTarget));
}
function findingRows(findings) {
  return findings.map(f=>el("tr","",el("td","",findingLink(f),el("span","subline",f.control_id)),el("td","",el("span","mono",f.resource_id),el("span","subline",f.resource_type)),el("td","",chip(f.severity)),el("td","",chip(f.status)),el("td","",el("span","mono",f.region)),el("td","",formatDate(f.last_seen))));
}
function findingTable(findings){return table(["Finding","Resource","Severity","Status","Region","Last observed"],findingRows(findings));}
function sortFindings(list){return [...list].sort((a,b)=>(a.status==="OPEN"?0:1)-(b.status==="OPEN"?0:1)||order.indexOf(a.severity)-order.indexOf(b.severity)||b.last_seen.localeCompare(a.last_seen));}
function signal(symbol,title,description) {return el("div","signal",el("span","symbol",symbol),el("div","",el("strong","",title),el("small","",description)));}
