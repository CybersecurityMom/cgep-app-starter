package main

import rego.v1

# METADATA
# title: Customer-managed S3 encryption
# description: GAP-01 and evidence storage
# custom:
#   framework: HIPAA Security Rule
#   control_id: "164.312(a)(2)(iv)"
#   severity: high
#   remediation: Configure SSE-KMS using aws_kms_key.capstone and enable rotation.

s3_kms_denials contains msg if {
    some name in ["uploads", "evidence"]
    not s3_kms_ok(name)
    msg := sprintf("[HIPAA 164.312(a)(2)(iv)] GAP-01: %s bucket must use the rotating customer-managed KMS key and all four public-access blocks.", [name])
}

s3_kms_ok(name) if {
    bucket_address := sprintf("aws_s3_bucket.%s", [name])
    resource(bucket_address)
    config_address := sprintf("aws_s3_bucket_server_side_encryption_configuration.%s", [name])
    enc := resource(config_address)
    enc.values.rule[0].apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    references(config_address, "bucket", sprintf("%s.id", [bucket_address]))
    references(config_address, "kms_master_key_id", "aws_kms_key.capstone.arn")
    resource("aws_kms_key.capstone").values.enable_key_rotation == true
    pab_address := sprintf("aws_s3_bucket_public_access_block.%s", [name])
    p := resource(pab_address).values
    references(pab_address, "bucket", sprintf("%s.id", [bucket_address]))
    every flag in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"] {
        p[flag] == true
    }
}

deny contains msg if {
    some msg in s3_kms_denials
}
