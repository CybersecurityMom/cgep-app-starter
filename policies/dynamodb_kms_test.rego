package main_test

import rego.v1
import data.main

dynamodb_kms_good := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_kms_key.capstone",
          "mode": "managed",
          "values": {
            "enable_key_rotation": true
          }
        },
        {
          "address": "aws_dynamodb_table.intake",
          "mode": "managed",
          "values": {
            "server_side_encryption": [
              {
                "enabled": true
              }
            ]
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_dynamodb_table.intake",
          "expressions": {
            "server_side_encryption": [
              {
                "kms_key_arn": {
                  "references": [
                    "aws_kms_key.capstone.arn"
                  ]
                }
              }
            ]
          }
        }
      ]
    }
  }
}

dynamodb_kms_bad := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_kms_key.capstone",
          "mode": "managed",
          "values": {
            "enable_key_rotation": true
          }
        },
        {
          "address": "aws_dynamodb_table.intake",
          "mode": "managed",
          "values": {
            "server_side_encryption": [
              {
                "enabled": false
              }
            ]
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_dynamodb_table.intake",
          "expressions": {
            "server_side_encryption": [
              {
                "kms_key_arn": {
                  "references": [
                    "aws_kms_key.capstone.arn"
                  ]
                }
              }
            ]
          }
        }
      ]
    }
  }
}

test_dynamodb_kms_compliant if {
    count(main.dynamodb_denials) == 0 with input as dynamodb_kms_good
}

test_dynamodb_kms_noncompliant if {
    count(main.dynamodb_denials) > 0 with input as dynamodb_kms_bad
}

test_dynamodb_kms_missing_fails if {
    count(main.dynamodb_denials) > 0 with input as {}
}
