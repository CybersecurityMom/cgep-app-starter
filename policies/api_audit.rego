package main

import rego.v1

# METADATA
# title: API auditing and authorization
# description: "GAP-08: omitted logging and throttling"
# custom:
#   framework: HIPAA Security Rule
#   control_id: "164.312(b)"
#   severity: high
#   remediation: Enable metadata-only CloudWatch access logs, IAM authorization, throttling, and explicit log retention.

api_denials contains "[HIPAA 164.312(b); 164.312(a)(1)] GAP-08: intake API needs IAM authorization, metadata access logs, retained log group and bounded throttling." if {
    not api_ok
}

api_ok if {
    resource("aws_apigatewayv2_route.intake").values.authorization_type == "AWS_IAM"
    stage := resource("aws_apigatewayv2_stage.default").values
    references("aws_apigatewayv2_stage.default", "destination_arn", "aws_cloudwatch_log_group.api.arn")
    fmt := json.unmarshal(stage.access_log_settings[0].format)
    fmt.requestId == "$context.requestId"
    fmt.status == "$context.status"
    every key, value in fmt {
        {"requestId", "requestTime", "routeKey", "status", "responseLength", "integrationLatency"}[key]
        startswith(value, "$context.")
    }
    stage.default_route_settings[0].throttling_rate_limit > 0
    stage.default_route_settings[0].throttling_rate_limit <= 2
    stage.default_route_settings[0].throttling_burst_limit > 0
    stage.default_route_settings[0].throttling_burst_limit <= 5
    resource("aws_cloudwatch_log_group.api").values.retention_in_days >= 7
}

deny contains msg if {
    some msg in api_denials
}
