variable "region" {
  type    = string
  default = "us-east-1"
}

variable "security_profile" {
  description = "AWS CLI profile for the security tooling account (where the pipeline runs)."
  type        = string
}

variable "workload_profile" {
  description = "AWS CLI profile for the workload account being scanned. May equal security_profile."
  type        = string
}

variable "approver_principal_arns" {
  description = "IAM users who may assume RaheGateApprover (session name is forced to their user name), e.g. arn:aws:iam::<ACCOUNT>:user/<you>."
  type        = list(string)
}

variable "operator_principal_arns" {
  description = "Optional principals allowed to run local read-only scans through the workload scanner role."
  type        = list(string)
  default     = []
}

variable "notification_email" {
  type    = string
  default = ""
}

variable "monthly_budget_usd" {
  type    = number
  default = 5
}

variable "live_remediation_enabled" {
  description = "Master switch. False still runs scans and ingestion; no approval workflow will start."
  type        = bool
  default     = true
}

variable "enable_security_hub" {
  type    = bool
  default = false
}

variable "approval_ttl_minutes" {
  type    = number
  default = 60
}
