function navigate(page){
  state.page=page;
  document.querySelectorAll("nav button").forEach(b=>{b.classList.toggle("active",b.dataset.page===page);b.setAttribute("aria-current",b.dataset.page===page?"page":"false");});
  document.getElementById("breadcrumb").textContent=labels[page];
  const pages={overview,findings:findingsPage,remediation,audit:auditPage,evaluation:evaluationPage,cloudtrail:cloudtrailPage};
  content.replaceChildren(...pages[page]());
}
document.querySelectorAll("nav button").forEach(b=>b.addEventListener("click",()=>navigate(b.dataset.page)));
document.getElementById("mode").textContent=isDemo?"SYNTHETIC DEMO":"LOCAL SNAPSHOT";
document.getElementById("nav-count").textContent=m.open_findings;
navigate("overview");
