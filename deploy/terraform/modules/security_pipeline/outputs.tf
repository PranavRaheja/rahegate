output "approval_url" {
  value = aws_lambda_function_url.approval.function_url
}

output "request_url" {
  value = aws_lambda_function_url.request.function_url
}

output "approver_role_arn" {
  value = aws_iam_role.approver.arn
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.remediation.arn
}

output "scanner_function_name" {
  value = aws_lambda_function.fn["scanner"].function_name
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "approvals_table" {
  value = aws_dynamodb_table.approvals.name
}

output "audit_bucket" {
  value = aws_s3_bucket.audit.id
}

output "queue_url" {
  value = aws_sqs_queue.findings.url
}

output "dlq_url" {
  value = aws_sqs_queue.dead_letter.url
}

output "notification_topic_arn" {
  value = aws_sns_topic.notifications.arn
}

output "scanner_principal_arns" {
  description = "Principals the workload scanner role must trust (scheduled scan + independent verification)."
  value       = [aws_iam_role.fn["scanner"].arn, aws_iam_role.fn["verify"].arn]
}

output "remediator_principal_arns" {
  description = "The only principal the workload remediator role may trust."
  value       = [aws_iam_role.fn["execute"].arn]
}
