locals {
  # The definition lives in remediation.asl.json so tests can execute the exact deployed workflow.
  definition = templatefile("${path.module}/remediation.asl.json", {
    partition                = local.partition
    preflight_arn            = aws_lambda_function.fn["preflight"].arn
    request_approval_arn     = aws_lambda_function.fn["request_approval"].arn
    execute_arn              = aws_lambda_function.fn["execute"].arn
    verify_arn               = aws_lambda_function.fn["verify"].arn
    record_outcome_arn       = aws_lambda_function.fn["record_outcome"].arn
    approval_timeout_seconds = var.remediation_policy.approval_ttl_minutes * 60
  })

  workflow_functions = ["preflight", "request_approval", "execute", "verify", "record_outcome"]
}

data "aws_iam_policy_document" "sfn_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${var.name_prefix}-state-machine"
  assume_role_policy = data.aws_iam_policy_document.sfn_trust.json
}

data "aws_iam_policy_document" "sfn" {
  statement {
    sid       = "InvokeWorkflowFunctionsOnly"
    actions   = ["lambda:InvokeFunction"]
    resources = flatten([for k in local.workflow_functions : [aws_lambda_function.fn[k].arn, "${aws_lambda_function.fn[k].arn}:*"]])
  }
  statement {
    sid = "VendedLogDelivery"
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sfn" {
  name   = "invoke-workflow"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}

resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/vendedlogs/states/${local.state_machine_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_sfn_state_machine" "remediation" {
  #checkov:skip=CKV_AWS_285:Execution data would log $$.Task.Token, an approval capability. History is logged without payloads.
  name       = local.state_machine_name
  role_arn   = aws_iam_role.sfn.arn
  type       = "STANDARD"
  definition = local.definition

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  depends_on = [aws_iam_role_policy.sfn]
}
