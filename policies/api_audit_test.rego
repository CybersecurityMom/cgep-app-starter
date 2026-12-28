package main_test

import rego.v1
import data.main

api_audit_good := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_route.intake",
          "mode": "managed",
          "values": {
            "authorization_type": "AWS_IAM"
          }
        },
        {
          "address": "aws_apigatewayv2_stage.default",
          "mode": "managed",
          "values": {
            "access_log_settings": [
              {
                "format": "{\"requestId\":\"$context.requestId\",\"status\":\"$context.status\"}"
              }
            ],
            "default_route_settings": [
              {
                "throttling_rate_limit": 2,
                "throttling_burst_limit": 5
              }
            ]
          }
        },
        {
          "address": "aws_cloudwatch_log_group.api",
          "mode": "managed",
          "values": {
            "retention_in_days": 7
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_stage.default",
          "expressions": {
            "access_log_settings": [
              {
                "destination_arn": {
                  "references": [
                    "aws_cloudwatch_log_group.api.arn"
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

api_audit_bad := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_route.intake",
          "mode": "managed",
          "values": {
            "authorization_type": "NONE"
          }
        },
        {
          "address": "aws_apigatewayv2_stage.default",
          "mode": "managed",
          "values": {
            "access_log_settings": [
              {
                "format": "{\"requestId\":\"$context.requestId\",\"status\":\"$context.status\"}"
              }
            ],
            "default_route_settings": [
              {
                "throttling_rate_limit": 2,
                "throttling_burst_limit": 5
              }
            ]
          }
        },
        {
          "address": "aws_cloudwatch_log_group.api",
          "mode": "managed",
          "values": {
            "retention_in_days": 7
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_apigatewayv2_stage.default",
          "expressions": {
            "access_log_settings": [
              {
                "destination_arn": {
                  "references": [
                    "aws_cloudwatch_log_group.api.arn"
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

test_api_audit_compliant if {
    count(main.api_denials) == 0 with input as api_audit_good
}

test_api_audit_noncompliant if {
    count(main.api_denials) > 0 with input as api_audit_bad
}

test_api_audit_missing_fails if {
    count(main.api_denials) > 0 with input as {}
}
