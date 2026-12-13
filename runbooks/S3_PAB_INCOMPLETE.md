# S3_PAB_INCOMPLETE: public access guardrail

## Scope
A bucket-level S3 Public Access Block flag is false or missing. This is a posture gap, **not proof** that a bucket is publicly accessible. Effective exposure also depends on account-level controls and bucket policies.

## Investigation
1. Identify bucket owner and intended use (website hosting and cross-account access are common exceptions).
2. Check account-level Public Access Block and bucket policy/access points.
3. Determine whether enabling all four flags would break a supported workflow.
4. Confirm permitted account, resource, and signed-off change window.

## Remediation
Apply all four S3 bucket PublicAccessBlock options only after explicit authorization. This can affect website or external access. Retain a record of the previous configuration.

## Verify
Read bucket public access block configuration again. Confirm all four are true. Document whether functionality was impacted.

## Rollback
Manual restoration of the recorded prior configuration under a separately approved change. Do not perform automatic rollback when a bucket may now contain more sensitive data.
