locals {
  functions = {
    scanner          = { handler = "rahegate.handlers.scanner.handler", timeout = 300, memory = 512 }
    ingest           = { handler = "rahegate.handlers.ingest.handler", timeout = 30, memory = 256 }
    preflight        = { handler = "rahegate.handlers.preflight.handler", timeout = 15, memory = 256 }
    request_approval = { handler = "rahegate.handlers.request_approval.handler", timeout = 15, memory = 256 }
    approval_api     = { handler = "rahegate.handlers.approval_api.handler", timeout = 15, memory = 256 }
    request_api      = { handler = "rahegate.handlers.request_api.handler", timeout = 15, memory = 256 }
    execute          = { handler = "rahegate.handlers.execute.handler", timeout = 30, memory = 256 }
    verify           = { handler = "rahegate.handlers.verify.handler", timeout = 30, memory = 256 }
    record_outcome   = { handler = "rahegate.handlers.record_outcome.handler", timeout = 15, memory = 256 }
  }

  function_names = { for k, _ in local.functions : k => "${var.name_prefix}-${replace(k, "_", "-")}" }

  approver_role_arn = "arn:${local.partition}:iam::${local.account_id}:role/${var.approver_role_name}"

  # Approver role sessions are named after the IAM user (trust policy), so the name identifies a person.
  approver_session_pattern = "arn:${local.partition}:sts::${local.account_id}:assumed-role/${var.approver_role_name}/*"
  approver_patterns        = concat([local.approver_session_pattern], var.additional_approver_patterns)
  requester_patterns = length(var.requester_patterns) > 0 ? var.requester_patterns : [
    "arn:${local.partition}:iam::${local.account_id}:user/*",
    "arn:${local.partition}:sts::${local.account_id}:assumed-role/AWSReservedSSO_*/*",
    local.approver_session_pattern,
  ]

  environment = {
    RAHEGATE_FINDINGS_TABLE       = aws_dynamodb_table.findings.name
    RAHEGATE_APPROVALS_TABLE      = aws_dynamodb_table.approvals.name
    RAHEGATE_EVENTS_TABLE         = aws_dynamodb_table.events.name
    RAHEGATE_AUDIT_BUCKET         = aws_s3_bucket.audit.id
    RAHEGATE_POLICY               = jsonencode(local.remediation_policy)
    RAHEGATE_TARGETS              = jsonencode([for id in var.workload_account_ids : { account_id = id, regions = var.scan_regions }])
    RAHEGATE_EXTERNAL_ID          = var.external_id
    RAHEGATE_SCANNER_ROLE_NAME    = var.scanner_role_name
    RAHEGATE_REMEDIATOR_ROLE_NAME = var.remediator_role_name
    RAHEGATE_STATE_MACHINE_ARN    = local.state_machine_arn
    RAHEGATE_APPROVAL_TOPIC_ARN   = aws_sns_topic.notifications.arn
    RAHEGATE_REQUESTS_TABLE       = aws_dynamodb_table.requests.name
    RAHEGATE_APPROVER_PATTERNS    = jsonencode(local.approver_patterns)
    RAHEGATE_REQUESTER_PATTERNS   = jsonencode(local.requester_patterns)
    RAHEGATE_SESSION_NAME_ROLES   = jsonencode([var.approver_role_name])
  }

  package_files = fileset(var.source_dir, "rahegate/**/*.{py,md,json}")
}

data "archive_file" "package" {
  type        = "zip"
  output_path = "${path.module}/.build/rahegate.zip"

  dynamic "source" {
    for_each = local.package_files
    content {
      content  = file("${var.source_dir}/${source.value}")
      filename = source.value
    }
  }
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  for_each             = local.functions
  name                 = local.function_names[each.key]
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  max_session_duration = 3600
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.functions
  name              = "/aws/lambda/${local.function_names[each.key]}"
  retention_in_days = var.log_retention_days
}

# ---- Per-function least privilege -------------------------------------------------------------
data "aws_iam_policy_document" "common" {
  for_each = local.functions

  statement {
    sid       = "OwnLogGroupOnly"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.fn[each.key].arn}:*"]
  }

  statement {
    sid       = "AppendAuditRecords"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/audit/*"]
  }

  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "scanner" {
  source_policy_documents = [data.aws_iam_policy_document.common["scanner"].json]
  statement {
    sid       = "AssumeReadOnlyWorkloadRoles"
    actions   = ["sts:AssumeRole"]
    resources = local.scanner_role_arns
  }
  statement {
    sid       = "WriteFindings"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "CheckExistingApprovals"
    actions   = ["dynamodb:Query"]
    resources = ["${aws_dynamodb_table.approvals.arn}/index/by_finding"]
  }
  statement {
    sid       = "RecordSystemRequest"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.requests.arn]
  }
  statement {
    sid       = "RequestApprovalWorkflow"
    actions   = ["states:StartExecution"]
    resources = [local.state_machine_arn]
  }
}

# No states:* and no sts:AssumeRole: a compromised parser cannot start or perform remediation.
data "aws_iam_policy_document" "ingest" {
  source_policy_documents = [data.aws_iam_policy_document.common["ingest"].json]
  statement {
    sid       = "ConsumeQueue"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
    resources = [aws_sqs_queue.findings.arn]
  }
  statement {
    sid       = "WriteImportedFindings"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.findings.arn, aws_dynamodb_table.events.arn]
  }
}

data "aws_iam_policy_document" "preflight" {
  source_policy_documents = [data.aws_iam_policy_document.common["preflight"].json]
  statement {
    sid       = "ReadFindings"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
}

data "aws_iam_policy_document" "request_approval" {
  source_policy_documents = [data.aws_iam_policy_document.common["request_approval"].json]
  statement {
    sid       = "ReadFindings"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "ClaimRequestRecord"
    actions   = ["dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.requests.arn]
  }
  statement {
    sid       = "CreatePendingApproval"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  statement {
    sid       = "NotifyApprovers"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.notifications.arn]
  }
}

# Records the authenticated requester, then starts the workflow. Cannot decide or execute anything.
data "aws_iam_policy_document" "request_api" {
  source_policy_documents = [data.aws_iam_policy_document.common["request_api"].json]
  statement {
    sid       = "ReadFindings"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "RecordAuthenticatedRequest"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.requests.arn]
  }
  statement {
    sid       = "StartWorkflow"
    actions   = ["states:StartExecution"]
    resources = [local.state_machine_arn]
  }
}

data "aws_iam_policy_document" "approval_api" {
  source_policy_documents = [data.aws_iam_policy_document.common["approval_api"].json]
  statement {
    sid       = "DecideApprovals"
    actions   = ["dynamodb:UpdateItem", "dynamodb:Scan"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  # SendTask* support no resource-level permissions (AWS service reference), so "*" is required.
  # The task token itself is the capability; only this role holds these actions.
  statement {
    sid       = "ResumeWorkflow"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure"]
    resources = ["*"]
  }
}

# The only function that can reach write credentials, and only for the remediator role.
data "aws_iam_policy_document" "execute" {
  source_policy_documents = [data.aws_iam_policy_document.common["execute"].json]
  statement {
    sid       = "ReadFindings"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "ConsumeApproval"
    actions   = ["dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  statement {
    sid       = "AssumeRemediatorRole"
    actions   = ["sts:AssumeRole"]
    resources = local.remediator_role_arns
  }
}

# Verification deliberately uses the read-only scanner role, not the writer's credentials.
data "aws_iam_policy_document" "verify" {
  source_policy_documents = [data.aws_iam_policy_document.common["verify"].json]
  statement {
    sid       = "ResolveFinding"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    sid       = "AssumeReadOnlyWorkloadRoles"
    actions   = ["sts:AssumeRole"]
    resources = local.scanner_role_arns
  }
}

data "aws_iam_policy_document" "record_outcome" {
  source_policy_documents = [data.aws_iam_policy_document.common["record_outcome"].json]
}

locals {
  function_policies = {
    scanner          = data.aws_iam_policy_document.scanner.json
    ingest           = data.aws_iam_policy_document.ingest.json
    preflight        = data.aws_iam_policy_document.preflight.json
    request_approval = data.aws_iam_policy_document.request_approval.json
    approval_api     = data.aws_iam_policy_document.approval_api.json
    request_api      = data.aws_iam_policy_document.request_api.json
    execute          = data.aws_iam_policy_document.execute.json
    verify           = data.aws_iam_policy_document.verify.json
    record_outcome   = data.aws_iam_policy_document.record_outcome.json
  }
}

resource "aws_iam_role_policy" "fn" {
  for_each = local.functions
  name     = "least-privilege"
  role     = aws_iam_role.fn[each.key].id
  policy   = local.function_policies[each.key]
}

resource "aws_lambda_function" "fn" {
  #checkov:skip=CKV_AWS_117:No VPC resources are accessed; a VPC would add NAT cost without reducing exposure.
  #checkov:skip=CKV_AWS_116:Async failures are handled by Step Functions catches and the SQS DLQ.
  #checkov:skip=CKV_AWS_173:Environment holds names and ARNs only, no secrets.
  #checkov:skip=CKV_AWS_272:Code signing is out of scope for the lab; package hash is pinned by Terraform.
  #checkov:skip=CKV_AWS_115:Reserved concurrency fails on new accounts with a 10-execution quota.
  for_each         = local.functions
  function_name    = local.function_names[each.key]
  role             = aws_iam_role.fn[each.key].arn
  handler          = each.value.handler
  runtime          = "python3.12"
  architectures    = [var.lambda_architecture]
  filename         = data.archive_file.package.output_path
  source_code_hash = data.archive_file.package.output_base64sha256
  timeout          = each.value.timeout
  memory_size      = each.value.memory

  environment {
    variables = local.environment
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.fn, aws_iam_role_policy.fn]
}

# ---- Triggers ---------------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "scan" {
  name                = "${var.name_prefix}-scheduled-scan"
  schedule_expression = var.scan_schedule
}

resource "aws_cloudwatch_event_target" "scan" {
  rule = aws_cloudwatch_event_rule.scan.name
  arn  = aws_lambda_function.fn["scanner"].arn
}

resource "aws_lambda_permission" "scan" {
  statement_id  = "AllowScheduledScan"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["scanner"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.scan.arn
}

resource "aws_lambda_event_source_mapping" "ingest" {
  event_source_arn        = aws_sqs_queue.findings.arn
  function_name           = aws_lambda_function.fn["ingest"].arn
  batch_size              = 10
  function_response_types = ["ReportBatchItemFailures"]
}

# ---- Approval API: IAM-authenticated function URL ----------------------------------------------
resource "aws_lambda_function_url" "approval" {
  function_name      = aws_lambda_function.fn["approval_api"].function_name
  authorization_type = "AWS_IAM"
}

# Same-account IAM users call this with identity-based permissions (lambda:InvokeFunctionUrl and
# lambda:InvokeFunction); the handler then checks requester patterns and AWS-asserted identity.
resource "aws_lambda_function_url" "request" {
  function_name      = aws_lambda_function.fn["request_api"].function_name
  authorization_type = "AWS_IAM"
}

# Account principal + aws:PrincipalArn (not the role ARN as principal): Identity Center roles are
# recreated with new IDs when permission sets are reprovisioned, which silently breaks ARN principals.
data "aws_iam_policy_document" "approver_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = var.approver_principal_arns
    }
    # The session name becomes the approver's identity, so the caller must not choose it.
    condition {
      test     = "StringEquals"
      variable = "sts:RoleSessionName"
      values   = ["$${aws:username}"]
    }
    dynamic "condition" {
      for_each = var.require_mfa_for_approvers ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "approver" {
  name                 = var.approver_role_name
  assume_role_policy   = data.aws_iam_policy_document.approver_trust.json
  max_session_duration = 3600
}

# Function URLs need both InvokeFunctionUrl and InvokeFunction. Both are granted on the function's
# resource policy (the pattern AWS documents), with InvokeFunction restricted to URL calls: a direct
# Invoke would let the caller hand-craft the requestContext identity the handler trusts.
resource "aws_lambda_permission" "approver_url" {
  statement_id           = "ApproverInvokeFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn["approval_api"].function_name
  principal              = aws_iam_role.approver.arn
  function_url_auth_type = "AWS_IAM"
}

resource "aws_lambda_permission" "approver_invoke" {
  statement_id             = "ApproverInvokeOnlyViaUrl"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.fn["approval_api"].function_name
  principal                = aws_iam_role.approver.arn
  invoked_via_function_url = true
}

# Guard rail on the role itself: even if someone later grants it lambda:InvokeFunction somewhere,
# it can never invoke a function except through a function URL.
data "aws_iam_policy_document" "approver" {
  statement {
    sid       = "DenyDirectInvoke"
    effect    = "Deny"
    actions   = ["lambda:InvokeFunction"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "lambda:InvokedViaFunctionUrl"
      values   = ["false"]
    }
  }
}

resource "aws_iam_role_policy" "approver" {
  name   = "deny-direct-invoke"
  role   = aws_iam_role.approver.id
  policy = data.aws_iam_policy_document.approver.json
}
