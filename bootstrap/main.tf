# Separate bootstrap: state storage and a read-only PR planning identity.
# Reuses the existing GitHub OIDC identity provider from the earlier labs.
# This local bootstrap state must never be committed to GitHub.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = "us-east-2"
  default_tags {
    tags = {
      Project   = "acme-health-intake"
      ManagedBy = "terraform"
      Purpose   = "capstone-ci-bootstrap"
    }
  }
}

variable "github_owner_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "GitHub owner ID must be numeric."
  }
}

variable "github_repo_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repo_id))
    error_message = "GitHub repository ID must be numeric."
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  partition = data.aws_partition.current.partition
  account   = data.aws_caller_identity.current.account_id
  legacy    = "repo:CybersecurityMom/cgep-app-starter"
  immutable = "repo:CybersecurityMom@${var.github_owner_id}/cgep-app-starter@${var.github_repo_id}"
  state_key = "capstone/terraform.tfstate"
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "state" {
  bucket        = "acme-health-intake-state-${random_id.suffix.hex}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Action    = "s3:*"
      Principal = "*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_iam_role" "plan" {
  name                 = "acme-health-capstone-plan"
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
            "${local.legacy}:pull_request",
            "${local.immutable}:pull_request",
            "${local.legacy}:ref:refs/heads/main",
            "${local.immutable}:ref:refs/heads/main"
          ]
        }
      }
    }]
  })
}

# Only state-object read access; no s3:PutObject, KMS decrypt, data reads
# from the intake table, or cloud resource mutations in the plan role.
resource "aws_iam_role_policy" "plan" {
  name = "capstone-plan-readonly"
  role = aws_iam_role.plan.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StateList"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = aws_s3_bucket.state.arn
      },
      {
        Sid      = "StateRead"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.state.arn}/${local.state_key}"
      },
      {
        Sid    = "InspectVpc"
        Effect = "Allow"
        Action = [
          "ec2:DescribeAvailabilityZones", "ec2:DescribeVpcs",
          "ec2:DescribeVpcAttribute", "ec2:DescribeSubnets",
          "ec2:DescribeRouteTables", "ec2:DescribeInternetGateways",
          "ec2:DescribeVpcEndpoints", "ec2:DescribeSecurityGroups",
          "ec2:DescribeSecurityGroupRules", "ec2:DescribeTags",
          "ec2:DescribePrefixLists", "ec2:DescribeManagedPrefixLists"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = "us-east-2" } }
      },
      {
        Sid    = "InspectLabBuckets"
        Effect = "Allow"
        Action = [
          "s3:ListBucket", "s3:GetBucket*", "s3:GetEncryptionConfiguration",
          "s3:GetAccelerateConfiguration",
          "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration",
          "s3:GetReplicationConfiguration"
        ]
        Resource = [
          "arn:${local.partition}:s3:::acme-health-intake-uploads-*",
          "arn:${local.partition}:s3:::acme-health-intake-evidence-*",
          "arn:${local.partition}:s3:::acme-health-intake-trail-*"
        ]
      },
      {
        Sid    = "InspectIntakeTable"
        Effect = "Allow"
        Action = [
          "dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive",
          "dynamodb:DescribeContinuousBackups", "dynamodb:ListTagsOfResource",
          "dynamodb:DescribeContributorInsights"
        ]
        Resource = "arn:${local.partition}:dynamodb:us-east-2:${local.account}:table/acme-health-intake-submissions-*"
      },
      {
        Sid    = "InspectLambda"
        Effect = "Allow"
        Action = [
          "lambda:GetFunction", "lambda:GetFunctionConfiguration",
          "lambda:GetPolicy", "lambda:GetFunctionConcurrency", "lambda:ListTags",
          "lambda:ListVersionsByFunction", "lambda:GetRuntimeManagementConfig",
          "lambda:GetFunctionCodeSigningConfig"
        ]
        Resource = "arn:${local.partition}:lambda:us-east-2:${local.account}:function:acme-health-intake-handler-*"
      },
      {
        Sid    = "InspectWorkloadRole"
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies", "iam:ListRoleTags"
        ]
        Resource = "arn:${local.partition}:iam::${local.account}:role/acme-health-intake-lambda-*"
      },
      {
        Sid      = "InspectApi"
        Effect   = "Allow"
        Action   = ["apigateway:GET"]
        Resource = "arn:${local.partition}:apigateway:us-east-2::/apis/*"
      },
      {
        Sid    = "InspectAuditConfiguration"
        Effect = "Allow"
        Action = [
          "cloudtrail:DescribeTrails", "cloudtrail:GetTrail",
          "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
          "cloudtrail:ListTags",
          "logs:DescribeLogGroups", "logs:ListTagsLogGroup", "logs:ListTagsForResource",
          "kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:GetKeyPolicy",
          "kms:ListAliases", "kms:ListResourceTags", "sts:GetCallerIdentity"
        ]
        Resource = "*"
      }
    ]
  })
}

output "state_bucket" {
  value = aws_s3_bucket.state.id
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "state_key" {
  value = local.state_key
}
