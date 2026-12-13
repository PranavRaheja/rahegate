output "security_account_id" {
  value = local.security_account
}

output "workload_account_id" {
  value = local.workload_account
}

output "lab_bucket" {
  value = module.workload.lab_bucket_name
}

output "approval_url" {
  value = module.pipeline.approval_url
}

output "request_url" {
  value = module.pipeline.request_url
}

output "approver_role_arn" {
  value = module.pipeline.approver_role_arn
}

output "state_machine_arn" {
  value = module.pipeline.state_machine_arn
}

output "scanner_function_name" {
  value = module.pipeline.scanner_function_name
}

output "audit_bucket" {
  value = module.pipeline.audit_bucket
}

output "findings_table" {
  value = module.pipeline.findings_table
}

output "workload_scanner_role_arn" {
  value = module.workload.scanner_role_arn
}

output "workload_remediator_role_arn" {
  value = module.workload.remediator_role_arn
}

output "external_id" {
  value = random_uuid.external_id.result
}

output "queue_url" {
  value = module.pipeline.queue_url
}

output "dlq_url" {
  value = module.pipeline.dlq_url
}
