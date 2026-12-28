package main

import rego.v1

# METADATA
# title: Customer-managed DynamoDB encryption
# description: GAP-02
# custom:
#   framework: HIPAA Security Rule
#   control_id: "164.312(a)(2)(iv)"
#   severity: high
#   remediation: Enable table encryption with the rotating capstone key.

dynamodb_denials contains "[HIPAA 164.312(a)(2)(iv)] GAP-02: intake table must use the rotating capstone KMS key." if {
    not dynamodb_ok
}

dynamodb_ok if {
    resource("aws_dynamodb_table.intake").values.server_side_encryption[0].enabled == true
    references("aws_dynamodb_table.intake", "kms_key_arn", "aws_kms_key.capstone.arn")
    resource("aws_kms_key.capstone").values.enable_key_rotation == true
}

deny contains msg if {
    some msg in dynamodb_denials
}
