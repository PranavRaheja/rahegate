variable "name_prefix" {
  type    = string
  default = "rahegate"
}

variable "source_dir" {
  description = "Path to the repository src/ directory; packaged into the Lambda zip."
  type        = string
}

variable "workload_account_ids" {
  description = "Accounts the scanner assumes into. Also the remediation account allowlist."
  type        = list(string)
  validation {
    condition     = alltrue([for id in var.workload_account_ids : can(regex("^\\d{12}$", id))])
    error_message = "Account IDs must be 12 digits."
  }
}

variable "scan_regions" {
  type    = list(string)
  default = ["us-east-1"]
}

variable "scan_schedule" {
  type    = string
  default = "rate(1 day)"
}

variable "external_id" {
  description = "sts:ExternalId presented when assuming workload roles (confused-deputy protection)."
  type        = string
}

variable "scanner_role_name" {
  type    = string
  default = "RaheGateScannerRole"
}

variable "remediator_role_name" {
  type    = string
  default = "RaheGateRemediatorRole"
}

variable "approver_role_name" {
  type    = string
  default = "RaheGateApprover"
}

variable "approver_principal_arns" {
  description = "IAM users (ARNs or ArnLike patterns) allowed to assume the approver role. Session name is forced to the IAM user name."
  type        = list(string)
  validation {
    condition     = alltrue([for a in var.approver_principal_arns : can(regex("^arn:aws[a-z-]*:iam::\\d{12}:user/", a))])
    error_message = "Approver principals must be IAM users: role session names are caller-chosen and cannot identify a person."
  }
}

variable "additional_approver_patterns" {
  description = "Extra caller ARN patterns allowed to approve directly. Only IAM users or Identity Center sessions (AWS-asserted names)."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for p in var.additional_approver_patterns : can(regex("^arn:aws[a-z-]*:(iam::\\d{12}:user/.+|sts::\\d{12}:assumed-role/AWSReservedSSO_.+/.+)$", p))])
    error_message = "Approver patterns must be IAM users or AWSReservedSSO_ sessions."
  }
}

variable "requester_patterns" {
  description = "Caller ARN patterns allowed to request approval manually. Empty = IAM users, Identity Center sessions and approver sessions in this account."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for p in var.requester_patterns : can(regex("^arn:aws[a-z-]*:(iam::\\d{12}:user/.+|sts::\\d{12}:assumed-role/.+/.+)$", p))])
    error_message = "Requester patterns must be IAM user or role-session ARN patterns."
  }
}

variable "require_mfa_for_approvers" {
  description = "Require aws:MultiFactorAuthPresent when assuming the approver role (use with IAM users)."
  type        = bool
  default     = false
}

variable "remediation_policy" {
  description = "Deterministic remediation gate. Changing it requires a Terraform apply (change-controlled)."
  type = object({
    live_remediation_enabled  = bool
    allowed_s3_buckets        = list(string)
    approval_ttl_minutes      = number
    max_finding_age_hours     = number
    require_bucket_opt_in_tag = bool
    auto_request_approval     = bool
  })
  validation {
    condition     = var.remediation_policy.approval_ttl_minutes >= 5 && var.remediation_policy.approval_ttl_minutes <= 1440
    error_message = "approval_ttl_minutes must be between 5 and 1440."
  }
}

variable "notification_email" {
  description = "Optional email for approval requests and alarms (confirm the SNS subscription email)."
  type        = string
  default     = ""
}

variable "audit_retention_mode" {
  type    = string
  default = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_retention_mode)
    error_message = "Use GOVERNANCE or COMPLIANCE."
  }
}

variable "audit_retention_days" {
  description = "Object Lock retention. COMPLIANCE + long retention makes the bucket undeletable until expiry."
  type        = number
  default     = 1
}

variable "audit_expiration_days" {
  type    = number
  default = 90
}

variable "audit_break_glass_arns" {
  description = "Principals still allowed s3:BypassGovernanceRetention on audit records. Empty = nobody."
  type        = list(string)
  default     = []
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "lambda_architecture" {
  type    = string
  default = "arm64"
}

variable "deletion_protection" {
  description = "DynamoDB deletion protection. Off by default so the lab can be torn down."
  type        = bool
  default     = false
}
