variable "scanner_role_name" {
  type    = string
  default = "RaheGateScannerRole"
}

variable "remediator_role_name" {
  type    = string
  default = "RaheGateRemediatorRole"
}

variable "external_id" {
  type = string
}

variable "scanner_principal_arns" {
  description = "Security-account Lambda roles allowed to assume the read-only role."
  type        = list(string)
}

variable "operator_principal_arns" {
  description = "Optional humans allowed to run `rahegate scan-aws --role-arn` with the read-only role."
  type        = list(string)
  default     = []
}

variable "remediator_principal_arns" {
  description = "Exactly the execute Lambda role; nothing else may assume write credentials."
  type        = list(string)
}

variable "remediable_bucket_names" {
  type = list(string)
}

variable "create_lab_bucket" {
  type    = bool
  default = true
}

variable "lab_bucket_name" {
  type    = string
  default = ""
}

variable "forward_security_hub_to_account" {
  description = "Security account ID to forward Security Hub CSPM events to. Empty disables forwarding."
  type        = string
  default     = ""
}

variable "enable_security_hub" {
  description = "Enable Security Hub CSPM here (30-day free trial, then billed per check)."
  type        = bool
  default     = false
}

data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  partition   = data.aws_partition.current.partition
  bucket_arns = [for b in var.remediable_bucket_names : "arn:${local.partition}:s3:::${b}"]
}

# ---- Read-only scanner role ------------------------------------------------------------------
data "aws_iam_policy_document" "scanner_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = concat(var.scanner_principal_arns, var.operator_principal_arns)
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

resource "aws_iam_role" "scanner" {
  name                 = var.scanner_role_name
  assume_role_policy   = data.aws_iam_policy_document.scanner_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "scanner" {
  #checkov:skip=CKV_AWS_356:Account-wide List/Describe calls cannot be scoped; all actions are read-only.
  # These actions do not support resource-level permissions, so "*" is required.
  statement {
    sid = "ListAndDescribe"
    actions = [
      "s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock", "ec2:DescribeSecurityGroups",
      "rds:DescribeDBInstances", "cloudtrail:DescribeTrails",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "ReadBucketConfiguration"
    actions   = ["s3:GetBucketLocation", "s3:GetBucketPublicAccessBlock"]
    resources = ["arn:${local.partition}:s3:::*"]
  }
  statement {
    sid       = "ReadAccessKeyMetadata"
    actions   = ["iam:ListUsers", "iam:ListAccessKeys"]
    resources = ["arn:${local.partition}:iam::*:user/*"]
  }
}

resource "aws_iam_role_policy" "scanner" {
  name   = "read-only-posture"
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.scanner.json
}

# ---- Remediator role: one API, explicit buckets ------------------------------------------------
data "aws_iam_policy_document" "remediator_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.remediator_principal_arns
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
    condition {
      test     = "StringLike"
      variable = "sts:RoleSessionName"
      values   = ["rahegate-remediate-*"]
    }
  }
}

resource "aws_iam_role" "remediator" {
  name                 = var.remediator_role_name
  assume_role_policy   = data.aws_iam_policy_document.remediator_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "remediator" {
  statement {
    sid       = "PublicAccessBlockOnAllowlistedBuckets"
    actions   = ["s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock", "s3:GetBucketTagging"]
    resources = local.bucket_arns
  }
  statement {
    sid       = "AccountContextForEvidence"
    actions   = ["s3:GetAccountPublicAccessBlock"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "remediator" {
  name   = "s3-public-access-block-only"
  role   = aws_iam_role.remediator.id
  policy = data.aws_iam_policy_document.remediator.json
}

# ---- Lab target: empty bucket, ACLs disabled, bucket-level PAB intentionally incomplete ---------
resource "aws_s3_bucket" "lab" {
  #checkov:skip=CKV_AWS_144:Disposable lab bucket.
  #checkov:skip=CKV_AWS_18:Disposable lab bucket; account CloudTrail covers management events.
  #checkov:skip=CKV_AWS_21:Disposable lab bucket.
  #checkov:skip=CKV2_AWS_62:Disposable lab bucket.
  #checkov:skip=CKV2_AWS_61:Disposable lab bucket.
  count         = var.create_lab_bucket ? 1 : 0
  bucket        = var.lab_bucket_name
  force_destroy = true
  tags = {
    RaheGateAllowRemediate = "true"
    Purpose                = "rahegate-remediation-lab"
  }
}

resource "aws_s3_bucket_ownership_controls" "lab" {
  count  = var.create_lab_bucket ? 1 : 0
  bucket = aws_s3_bucket.lab[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lab" {
  count  = var.create_lab_bucket ? 1 : 0
  bucket = aws_s3_bucket.lab[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Deliberately incomplete so RaheGate has something real to detect. The account-level block,
# disabled ACLs and an empty bucket keep it non-public. Terraform ignores drift on the flags the
# workflow fixes; reset the lab with `terraform apply -replace=...`.
resource "aws_s3_bucket_public_access_block" "lab" {
  #checkov:skip=CKV_AWS_53:Intentional remediation target.
  #checkov:skip=CKV_AWS_55:Intentional remediation target.
  #checkov:skip=CKV_AWS_56:Intentional remediation target.
  count                   = var.create_lab_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.lab[0].id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = true
  restrict_public_buckets = false

  lifecycle {
    ignore_changes = [block_public_acls, ignore_public_acls, restrict_public_buckets]
  }
  depends_on = [aws_s3_bucket_ownership_controls.lab]
}

# ---- Optional: Security Hub CSPM and cross-account event forwarding ----------------------------
resource "aws_securityhub_account" "this" {
  count                    = var.enable_security_hub ? 1 : 0
  enable_default_standards = true
}

resource "aws_cloudwatch_event_rule" "forward" {
  count       = var.forward_security_hub_to_account == "" ? 0 : 1
  name        = "rahegate-forward-securityhub"
  description = "Forward Security Hub CSPM ASFF findings to the security tooling account"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
  })
}

data "aws_iam_policy_document" "events_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "forward" {
  count              = var.forward_security_hub_to_account == "" ? 0 : 1
  name               = "RaheGateEventForwarder"
  assume_role_policy = data.aws_iam_policy_document.events_trust.json
}

resource "aws_iam_role_policy" "forward" {
  count = var.forward_security_hub_to_account == "" ? 0 : 1
  name  = "put-events-to-security-bus"
  role  = aws_iam_role.forward[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = "arn:${local.partition}:events:${data.aws_region.current.region}:${var.forward_security_hub_to_account}:event-bus/default"
    }]
  })
}

resource "aws_cloudwatch_event_target" "forward" {
  count    = var.forward_security_hub_to_account == "" ? 0 : 1
  rule     = aws_cloudwatch_event_rule.forward[0].name
  arn      = "arn:${local.partition}:events:${data.aws_region.current.region}:${var.forward_security_hub_to_account}:event-bus/default"
  role_arn = aws_iam_role.forward[0].arn
}

output "scanner_role_arn" {
  value = aws_iam_role.scanner.arn
}

output "remediator_role_arn" {
  value = aws_iam_role.remediator.arn
}

output "lab_bucket_name" {
  value = var.create_lab_bucket ? aws_s3_bucket.lab[0].id : null
}
