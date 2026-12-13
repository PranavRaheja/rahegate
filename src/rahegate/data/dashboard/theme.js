const themeToggle=document.getElementById("theme-toggle");
function applyTheme(theme){
  document.documentElement.dataset.theme=theme;
  themeToggle.textContent=theme==="dark"?"Light mode":"Dark mode";
  themeToggle.setAttribute("aria-pressed",String(theme==="dark"));
}
let initialTheme="light";
try{if(localStorage.getItem("rahegate-theme")==="dark")initialTheme="dark";}catch(e){}
applyTheme(initialTheme);
themeToggle.addEventListener("click",()=>{
  const next=document.documentElement.dataset.theme==="dark"?"light":"dark";
  applyTheme(next);
  try{localStorage.setItem("rahegate-theme",next);}catch(e){}
});
