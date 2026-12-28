# Main-only deployment identity for the already-provisioned capstone.
# The first workload deployment was performed manually from a verified plan.
# Keep this automation identity deliberately bounded: it can apply the
# supported in-place audit-log retention change, lock/write Terraform state
# and append signed evidence; it cannot create/delete workload resources.

variable "evidence_vault_name" {
  type = string
  validation {
    condition     = can(regex("^acme-health-intake-evidence-[0-9a-f]{8}$", var.evidence_vault_name))
    error_message = "Input must be the dedicated capstone evidence bucket."
  }
}
variable "kms_key_arn" {
  type = string
}
variable "api_log_group_arn" {
  type = string
}

locals {
  evidence_arn = "arn:${local.partition}:s3:::${var.evidence_vault_name}"
  api_log_arn = trimsuffix(var.api_log_group_arn, ":*")
}

resource "aws_iam_role" "deploy" {
  name                 = "acme-health-capstone-deploy"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = [
            "${local.legacy}:ref:refs/heads/main",
            "${local.immutable}:ref:refs/heads/main"
          ]
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "deploy_read" {
  name   = "capstone-deploy-config-read"
  role   = aws_iam_role.deploy.id
  policy = aws_iam_role_policy.plan.policy
}

resource "aws_iam_role_policy" "deploy_write" {
  name = "capstone-deploy-bounded-write"
  role = aws_iam_role.deploy.id

  lifecycle {
    precondition {
      condition = startswith(var.kms_key_arn, "arn:${local.partition}:kms:us-east-2:${local.account}:key/")
      error_message = "KMS ARN must be a key in the capstone account and region."
    }
    precondition {
      condition = startswith(local.api_log_arn, "arn:${local.partition}:logs:us-east-2:${local.account}:log-group:/aws/apigateway/acme-health-intake-")
      error_message = "Only the capstone API log group may be modified."
    }
  }

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteExactStateObject"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = "${aws_s3_bucket.state.arn}/${local.state_key}"
      },
      {
        Sid      = "ManageExactStateLock"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${aws_s3_bucket.state.arn}/${local.state_key}.tflock"
      },
      {
        Sid      = "AdjustApiAuditRetention"
        Effect   = "Allow"
        Action   = ["logs:PutRetentionPolicy"]
        Resource = [local.api_log_arn, "${local.api_log_arn}:*"]
      },
      {
        Sid      = "AppendEvidenceAndReadRetention"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObjectRetention"]
        Resource = "${local.evidence_arn}/runs/*"
      },
      {
        Sid      = "EvidenceKeyViaS3"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.kms_key_arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.us-east-2.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${local.evidence_arn}/runs/*" }
        }
      }
    ]
  })
}

output "deploy_role_arn" {
  description = "Main-only, bounded deployment and evidence role"
  value       = aws_iam_role.deploy.arn
}
