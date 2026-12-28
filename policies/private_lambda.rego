package main

import rego.v1

# METADATA
# title: Private application networking
# description: "GAP-05: Lambda outside starter private subnets"
# custom:
#   framework: HIPAA Security Rule
#   control_id: "164.312(e)(1)"
#   severity: high
#   remediation: Attach the intake Lambda to the starter private subnets and a security group with HTTPS-only egress to gateway endpoints.

network_denials contains "[HIPAA 164.312(e)(1)] GAP-05: Lambda must use the existing private subnets, constrained security group, and S3/DynamoDB gateway endpoints." if {
    not private_network_ok
}

private_network_ok if {
    f := resource("aws_lambda_function.intake")
    count(f.values.vpc_config) == 1
    references("aws_lambda_function.intake", "subnet_ids", "aws_subnet.private")
    references("aws_lambda_function.intake", "security_group_ids", "aws_security_group.lambda.id")
    resource("aws_subnet.private[0]").values.map_public_ip_on_launch == false
    resource("aws_subnet.private[1]").values.map_public_ip_on_launch == false
    sg := resource("aws_security_group.lambda").values
    count(object.get(sg, "ingress", [])) == 0
    count(sg.egress) == 1
    sg.egress[0].from_port == 443
    sg.egress[0].to_port == 443
    sg.egress[0].protocol == "tcp"
    count(object.get(sg.egress[0], "cidr_blocks", [])) == 0
    count(object.get(sg.egress[0], "ipv6_cidr_blocks", [])) == 0
    references("aws_security_group.lambda", "prefix_list_ids", "aws_vpc_endpoint.s3.prefix_list_id")
    references("aws_security_group.lambda", "prefix_list_ids", "aws_vpc_endpoint.dynamodb.prefix_list_id")
    resource("aws_vpc_endpoint.s3").values.vpc_endpoint_type == "Gateway"
    resource("aws_vpc_endpoint.dynamodb").values.vpc_endpoint_type == "Gateway"
}

deny contains msg if {
    some msg in network_denials
}
