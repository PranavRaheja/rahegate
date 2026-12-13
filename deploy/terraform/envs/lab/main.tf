data "aws_caller_identity" "security" {
  provider = aws.security
}

data "aws_caller_identity" "workload" {
  provider = aws.workload
}

resource "random_uuid" "external_id" {}

resource "random_id" "lab_suffix" {
  byte_length = 4
}

locals {
  security_account = data.aws_caller_identity.security.account_id
  workload_account = data.aws_caller_identity.workload.account_id
  cross_account    = local.security_account != local.workload_account
  lab_bucket       = "rahegate-lab-target-${random_id.lab_suffix.hex}"
}

module "pipeline" {
  source    = "../../modules/security_pipeline"
  providers = { aws = aws.security }

  source_dir              = abspath("${path.root}/../../../../src")
  workload_account_ids    = [local.workload_account]
  scan_regions            = [var.region]
  external_id             = random_uuid.external_id.result
  approver_principal_arns = var.approver_principal_arns
  notification_email      = var.notification_email

  remediation_policy = {
    live_remediation_enabled  = var.live_remediation_enabled
    allowed_s3_buckets        = [local.lab_bucket]
    approval_ttl_minutes      = var.approval_ttl_minutes
    max_finding_age_hours     = 24
    require_bucket_opt_in_tag = true
    auto_request_approval     = true
  }
}

module "workload" {
  source    = "../../modules/workload_roles"
  providers = { aws = aws.workload }

  external_id               = random_uuid.external_id.result
  scanner_principal_arns    = module.pipeline.scanner_principal_arns
  remediator_principal_arns = module.pipeline.remediator_principal_arns
  operator_principal_arns   = var.operator_principal_arns
  remediable_bucket_names   = [local.lab_bucket]
  create_lab_bucket         = true
  lab_bucket_name           = local.lab_bucket
  enable_security_hub       = var.enable_security_hub

  forward_security_hub_to_account = local.cross_account ? local.security_account : ""
}

resource "aws_budgets_budget" "lab" {
  provider     = aws.security
  count        = var.notification_email == "" ? 0 : 1
  name         = "rahegate-lab-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Measure usage before credits: on the AWS Free plan net cost is $0, so a credit-inclusive budget never alerts.
  cost_types {
    include_credit = false
    include_refund = false
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.notification_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.notification_email]
  }
}
