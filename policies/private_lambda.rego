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
    count(object.get(sg.egress[0], "security_groups", [])) == 0
    sg.egress[0].self == false
    # Terraform represents set-valued inline security-group egress as one
    # aggregate expression. Require exactly the two endpoint references,
    # including Terraform's accompanying resource-level references.
    expr := configured("aws_security_group.lambda").expressions.egress
    actual := {ref | some ref in expr.references}
    actual == {
        "aws_vpc_endpoint.s3.prefix_list_id",
        "aws_vpc_endpoint.s3",
        "aws_vpc_endpoint.dynamodb.prefix_list_id",
        "aws_vpc_endpoint.dynamodb",
    }
    no_declared_ingress
    resource("aws_vpc_endpoint.s3").values.vpc_endpoint_type == "Gateway"
    resource("aws_vpc_endpoint.dynamodb").values.vpc_endpoint_type == "Gateway"
}

deny contains msg if {
    some msg in network_denials
}

# Computed ingress may be omitted for a new SG. Its configuration must
# not declare an inbound rule, including standalone ingress resources.
no_declared_ingress if {
    e := configured("aws_security_group.lambda").expressions
    not e.ingress
    not standalone_ingress
}

no_declared_ingress if {
    configured("aws_security_group.lambda").expressions.ingress.constant_value == []
    not standalone_ingress
}

standalone_ingress if {
    some r in input.planned_values.root_module.resources
    startswith(r.address, "aws_vpc_security_group_ingress_rule.")
}

standalone_ingress if {
    some r in input.planned_values.root_module.resources
    startswith(r.address, "aws_security_group_rule.")
    object.get(r.values, "type", "") != "egress"
}
