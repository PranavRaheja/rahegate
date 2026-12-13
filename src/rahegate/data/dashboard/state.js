"use strict";
const data = JSON.parse(document.getElementById("snapshot").textContent);
const m = data.metrics;
const content = document.getElementById("content");
const dialog = document.getElementById("detail");
const isDemo = data.mode === "synthetic_demo";
const order = ["CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL"];
const labels = {overview:"Overview",findings:"Findings",remediation:"Remediation",audit:"Audit trail",evaluation:"Evaluation",cloudtrail:"CloudTrail"};
const state = {page:"overview", search:"", severity:"ALL", status:"ALL", account:"ALL"};
let lastTrigger = null;

