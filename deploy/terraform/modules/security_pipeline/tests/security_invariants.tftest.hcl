# Offline IaC unit tests: `terraform test` with a mocked AWS provider. No credentials, no API calls.
mock_provider "aws" {


  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  # The provider validates ARN syntax, so computed ARNs need realistic mock values.
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:123456789012:mock" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = { arn = "arn:aws:sqs:us-east-1:123456789012:mock", url = "https://sqs.us-east-1.amazonaws.com/123456789012/mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:mock" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/mock" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::mock-audit", id = "mock-audit" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/mock" }
  }
  mock_resource "aws_sfn_state_machine" {
    defaults = { arn = "arn:aws:states:us-east-1:123456789012:stateMachine:mock" }
  }
  # Rendered JSON is a placeholder; assertions inspect the statement blocks, which stay real.
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

# Distinct table ARNs, so table-level boundary assertions cannot pass or fail by mock coincidence.
override_resource {
  target = aws_dynamodb_table.findings
  values = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/findings" }
}
override_resource {
  target = aws_dynamodb_table.approvals
  values = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/approvals" }
}
override_resource {
  target = aws_dynamodb_table.events
  values = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/events" }
}
override_resource {
  target = aws_dynamodb_table.requests
  values = { arn = "arn:aws:dynamodb:us-east-1:123456789012:table/requests" }
}

variables {
  source_dir              = "../../../../src"
  workload_account_ids    = ["111122223333"]
  external_id             = "test-external-id"
  approver_principal_arns = ["arn:aws:iam::123456789012:user/alice"]
  remediation_policy = {
    live_remediation_enabled  = true
    allowed_s3_buckets        = ["rahegate-lab-target-test"]
    approval_ttl_minutes      = 60
    max_finding_age_hours     = 24
    require_bucket_opt_in_tag = true
    auto_request_approval     = true
  }
}

run "state_machine_transitions_are_coherent" {
  command = apply

  assert {
    condition = alltrue([
      for name, state in jsondecode(aws_sfn_state_machine.remediation.definition).States :
      contains(keys(jsondecode(aws_sfn_state_machine.remediation.definition).States), state.Next)
      if try(state.Next, null) != null
    ])
    error_message = "Every Next must reference a defined state."
  }

  assert {
    condition = alltrue(flatten([
      for name, state in jsondecode(aws_sfn_state_machine.remediation.definition).States : [
        for c in try(state.Catch, []) : contains(keys(jsondecode(aws_sfn_state_machine.remediation.definition).States), c.Next)
      ]
    ]))
    error_message = "Every Catch must route to a defined state."
  }

  assert {
    condition     = jsondecode(aws_sfn_state_machine.remediation.definition).States.RequestApproval.TimeoutSeconds == 3600
    error_message = "Approval wait must time out at the policy TTL."
  }

  assert {
    condition = !contains(flatten([
      for r in try(jsondecode(aws_sfn_state_machine.remediation.definition).States.Execute.Retry, []) : r.ErrorEquals
    ]), "States.ALL")
    error_message = "Execute must never blanket-retry: the approval is single use."
  }
}

run "least_privilege_boundaries" {
  command = apply

  assert {
    condition = length([
      for a in flatten(data.aws_iam_policy_document.ingest.statement[*].actions) : a
      if startswith(a, "states:") || a == "sts:AssumeRole"
    ]) == 0
    error_message = "The ingest function must not be able to start workflows or assume workload roles."
  }

  assert {
    condition = alltrue([
      for doc in [data.aws_iam_policy_document.scanner, data.aws_iam_policy_document.ingest,
        data.aws_iam_policy_document.preflight, data.aws_iam_policy_document.request_approval,
        data.aws_iam_policy_document.approval_api, data.aws_iam_policy_document.verify,
      data.aws_iam_policy_document.record_outcome] :
      length([for r in flatten(doc.statement[*].resources) : r if strcontains(r, ":role/RaheGateRemediatorRole")]) == 0
    ])
    error_message = "Only the execute function may reference the write-capable remediator role."
  }

  assert {
    condition = contains(flatten(data.aws_iam_policy_document.execute.statement[*].resources),
    "arn:aws:iam::111122223333:role/RaheGateRemediatorRole")
    error_message = "Execute must be scoped to the workload remediator role."
  }

  assert {
    condition = length([
      for a in flatten(data.aws_iam_policy_document.approval_api.statement[*].actions) : a
      if a == "sts:AssumeRole" || a == "s3:PutBucketPublicAccessBlock"
    ]) == 0
    error_message = "Approving must never carry the ability to change resources."
  }

  assert {
    condition     = aws_lambda_permission.approver_invoke.invoked_via_function_url == true
    error_message = "The approver's InvokeFunction grant must be limited to function URL calls."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.approver.statement : s
      if s.effect == "Deny" && contains(s.actions, "lambda:InvokeFunction")
    ]) == 1
    error_message = "The approver role must explicitly deny direct (non-URL) Lambda invocation."
  }

  assert {
    condition = length([
      for s in data.aws_iam_policy_document.approver.statement : s if s.effect != "Deny"
    ]) == 0
    error_message = "The approver role must carry no Allow statements of its own."
  }

  assert {
    condition = contains(flatten([
      for s in data.aws_iam_policy_document.approver_trust.statement : [for c in s.condition : c.variable]
    ]), "aws:PrincipalArn")
    error_message = "Approver trust must pin principals with aws:PrincipalArn (stable for Identity Center roles)."
  }

  assert {
    condition = contains(flatten([
      for s in data.aws_iam_policy_document.approver_trust.statement : flatten([for c in s.condition : c.values if c.variable == "sts:RoleSessionName"])
    ]), "$${aws:username}")
    error_message = "Approver sessions must be named after the IAM user so the name identifies a person."
  }

  assert {
    condition = contains(flatten(data.aws_iam_policy_document.request_api.statement[*].actions), "states:StartExecution") && length([
      for a in flatten(data.aws_iam_policy_document.request_api.statement[*].actions) : a
      if startswith(a, "states:Send") || a == "sts:AssumeRole"
    ]) == 0
    error_message = "The request API may start workflows but never decide approvals or assume roles."
  }

  assert {
    condition     = !contains(flatten(data.aws_iam_policy_document.approval_api.statement[*].actions), "states:StartExecution")
    error_message = "Approvers' endpoint must not be able to start workflows (requester and approver paths stay separate)."
  }

  assert {
    condition = length([
      for doc in [data.aws_iam_policy_document.ingest, data.aws_iam_policy_document.approval_api,
      data.aws_iam_policy_document.execute, data.aws_iam_policy_document.verify] :
      doc if contains(flatten(doc.statement[*].resources), aws_dynamodb_table.requests.arn)
    ]) == 0
    error_message = "Only the scanner, request API and request_approval may touch request records."
  }

  assert {
    condition     = aws_lambda_function_url.request.authorization_type == "AWS_IAM"
    error_message = "The request endpoint must require SigV4 (AWS_IAM) authentication."
  }

  assert {
    condition     = aws_lambda_function_url.approval.authorization_type == "AWS_IAM"
    error_message = "The approval endpoint must require SigV4 (AWS_IAM) authentication."
  }
}

run "audit_trail_is_worm" {
  command = apply

  assert {
    condition     = aws_s3_bucket.audit.object_lock_enabled
    error_message = "Audit bucket must have Object Lock enabled."
  }

  assert {
    condition     = one(one(aws_s3_bucket_object_lock_configuration.audit.rule).default_retention).mode == "GOVERNANCE"
    error_message = "Default retention must be applied to every audit record."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.audit.block_public_policy && aws_s3_bucket_public_access_block.audit.restrict_public_buckets
    error_message = "Audit bucket must block public access."
  }
}
