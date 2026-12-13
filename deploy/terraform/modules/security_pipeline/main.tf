data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition

  state_machine_name = "${var.name_prefix}-remediation"
  state_machine_arn  = "arn:${local.partition}:states:${local.region}:${local.account_id}:stateMachine:${local.state_machine_name}"

  scanner_role_arns    = [for id in var.workload_account_ids : "arn:${local.partition}:iam::${id}:role/${var.scanner_role_name}"]
  remediator_role_arns = [for id in var.workload_account_ids : "arn:${local.partition}:iam::${id}:role/${var.remediator_role_name}"]

  remediation_policy = merge(var.remediation_policy, {
    allowed_account_ids = var.workload_account_ids
    allowed_control_ids = ["S3_PAB_INCOMPLETE"]
    opt_in_tag_key      = "RaheGateAllowRemediate"
    opt_in_tag_value    = "true"
  })
}

# ---------------------------------------------------------------------------------------------
# State: findings, approvals, processed events
# ---------------------------------------------------------------------------------------------
resource "aws_dynamodb_table" "findings" {
  name                        = "${var.name_prefix}-findings"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "finding_id"
  deletion_protection_enabled = var.deletion_protection

  attribute {
    name = "finding_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table" "approvals" {
  name                        = "${var.name_prefix}-approvals"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "approval_id"
  deletion_protection_enabled = var.deletion_protection

  attribute {
    name = "approval_id"
    type = "S"
  }

  attribute {
    name = "finding_id"
    type = "S"
  }

  global_secondary_index {
    name            = "by_finding"
    projection_type = "ALL"
    key_schema {
      attribute_name = "finding_id"
      key_type       = "HASH"
    }
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table" "requests" {
  name                        = "${var.name_prefix}-requests"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "request_id"
  deletion_protection_enabled = var.deletion_protection

  attribute {
    name = "request_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table" "events" {
  name                        = "${var.name_prefix}-processed-events"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "event_id"
  deletion_protection_enabled = var.deletion_protection

  attribute {
    name = "event_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# ---------------------------------------------------------------------------------------------
# Audit: S3 Object Lock (WORM). Writers get s3:PutObject only.
# ---------------------------------------------------------------------------------------------
resource "aws_s3_bucket" "audit" {
  bucket_prefix       = "${var.name_prefix}-audit-"
  object_lock_enabled = true
  force_destroy       = true
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    default_retention {
      mode = var.audit_retention_mode
      days = var.audit_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit]
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    id     = "expire-audit-records"
    status = "Enabled"
    filter {}
    expiration {
      days = var.audit_expiration_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit]
}

data "aws_iam_policy_document" "audit_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyGovernanceBypass"
    effect    = "Deny"
    actions   = ["s3:BypassGovernanceRetention"]
    resources = ["${aws_s3_bucket.audit.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    dynamic "condition" {
      for_each = length(var.audit_break_glass_arns) > 0 ? [1] : []
      content {
        test     = "ArnNotLike"
        variable = "aws:PrincipalArn"
        values   = var.audit_break_glass_arns
      }
    }
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket     = aws_s3_bucket.audit.id
  policy     = data.aws_iam_policy_document.audit_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.audit]
}

# ---------------------------------------------------------------------------------------------
# Ingestion: Security Hub CSPM (ASFF) -> EventBridge -> SQS (+DLQ) -> ingest Lambda
# ---------------------------------------------------------------------------------------------
resource "aws_sqs_queue" "dead_letter" {
  name                      = "${var.name_prefix}-cspm-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "findings" {
  name                       = "${var.name_prefix}-cspm-findings"
  message_retention_seconds  = 345600
  visibility_timeout_seconds = 180
  sqs_managed_sse_enabled    = true
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter.arn
    maxReceiveCount     = 3
  })
}

resource "aws_cloudwatch_event_rule" "cspm" {
  name        = "${var.name_prefix}-cspm-asff"
  description = "Security Hub CSPM ASFF findings (local or forwarded from workload accounts)"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
  })
}

resource "aws_cloudwatch_event_target" "cspm" {
  rule = aws_cloudwatch_event_rule.cspm.name
  arn  = aws_sqs_queue.findings.arn
}

data "aws_iam_policy_document" "sqs_eventbridge" {
  statement {
    sid       = "AllowThisEventBridgeRuleOnly"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.findings.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.cspm.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "findings" {
  queue_url = aws_sqs_queue.findings.id
  policy    = data.aws_iam_policy_document.sqs_eventbridge.json
}

# Workload accounts forward their Security Hub events to this account's default bus.
data "aws_iam_policy_document" "event_bus" {
  count = length(local.forwarding_accounts) > 0 ? 1 : 0
  statement {
    sid       = "AllowWorkloadSecurityHubForwarding"
    effect    = "Allow"
    actions   = ["events:PutEvents"]
    resources = ["arn:${local.partition}:events:${local.region}:${local.account_id}:event-bus/default"]
    principals {
      type        = "AWS"
      identifiers = [for id in local.forwarding_accounts : "arn:${local.partition}:iam::${id}:root"]
    }
  }
}

locals {
  forwarding_accounts = [for id in var.workload_account_ids : id if id != local.account_id]
}

resource "aws_cloudwatch_event_bus_policy" "default" {
  count          = length(local.forwarding_accounts) > 0 ? 1 : 0
  event_bus_name = "default"
  policy         = data.aws_iam_policy_document.event_bus[0].json
}

# ---------------------------------------------------------------------------------------------
# Notifications. Unencrypted on purpose: CloudWatch alarms cannot publish to a topic encrypted
# with the AWS-managed aws/sns key, and a customer-managed key costs $1/month. Messages carry
# resource names only, never credentials or task tokens.
# ---------------------------------------------------------------------------------------------
resource "aws_sns_topic" "notifications" {
  #checkov:skip=CKV_AWS_26:See comment above; lab cost trade-off, no secrets in messages.
  name = "${var.name_prefix}-notifications"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.notification_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.notifications.arn
  protocol  = "email"
  endpoint  = var.notification_email
}
