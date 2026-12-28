package main_test

import rego.v1
import data.main

private_lambda_good := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "mode": "managed",
          "values": {
            "vpc_config": [
              {}
            ]
          }
        },
        {
          "address": "aws_subnet.private[0]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_subnet.private[1]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_security_group.lambda",
          "mode": "managed",
          "values": {
            "egress": [
              {
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "self": false
              }
            ]
          }
        },
        {
          "address": "aws_vpc_endpoint.s3",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        },
        {
          "address": "aws_vpc_endpoint.dynamodb",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "expressions": {
            "vpc_config": [
              {
                "subnet_ids": {
                  "references": [
                    "aws_subnet.private"
                  ]
                },
                "security_group_ids": {
                  "references": [
                    "aws_security_group.lambda.id"
                  ]
                }
              }
            ]
          }
        },
        {
          "address": "aws_security_group.lambda",
          "expressions": {
            "egress": {
              "references": [
                "aws_vpc_endpoint.s3.prefix_list_id",
                "aws_vpc_endpoint.s3",
                "aws_vpc_endpoint.dynamodb.prefix_list_id",
                "aws_vpc_endpoint.dynamodb"
              ]
            }
          }
        }
      ]
    }
  }
}

private_lambda_bad := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "mode": "managed",
          "values": {
            "vpc_config": []
          }
        },
        {
          "address": "aws_subnet.private[0]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_subnet.private[1]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_security_group.lambda",
          "mode": "managed",
          "values": {
            "egress": [
              {
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "self": false
              }
            ]
          }
        },
        {
          "address": "aws_vpc_endpoint.s3",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        },
        {
          "address": "aws_vpc_endpoint.dynamodb",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "expressions": {
            "vpc_config": [
              {
                "subnet_ids": {
                  "references": [
                    "aws_subnet.private"
                  ]
                },
                "security_group_ids": {
                  "references": [
                    "aws_security_group.lambda.id"
                  ]
                }
              }
            ]
          }
        },
        {
          "address": "aws_security_group.lambda",
          "expressions": {
            "egress": {
              "references": [
                "aws_vpc_endpoint.s3.prefix_list_id",
                "aws_vpc_endpoint.s3",
                "aws_vpc_endpoint.dynamodb.prefix_list_id",
                "aws_vpc_endpoint.dynamodb"
              ]
            }
          }
        }
      ]
    }
  }
}

private_lambda_wrong_reference := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "mode": "managed",
          "values": {
            "vpc_config": [
              {}
            ]
          }
        },
        {
          "address": "aws_subnet.private[0]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_subnet.private[1]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_security_group.lambda",
          "mode": "managed",
          "values": {
            "egress": [
              {
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "self": false
              }
            ]
          }
        },
        {
          "address": "aws_vpc_endpoint.s3",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        },
        {
          "address": "aws_vpc_endpoint.dynamodb",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "expressions": {
            "vpc_config": [
              {
                "subnet_ids": {
                  "references": [
                    "aws_subnet.private"
                  ]
                },
                "security_group_ids": {
                  "references": [
                    "aws_security_group.lambda.id"
                  ]
                }
              }
            ]
          }
        },
        {
          "address": "aws_security_group.lambda",
          "expressions": {
            "egress": {
              "references": [
                "aws_vpc_endpoint.s3.prefix_list_id",
                "aws_vpc_endpoint.s3"
              ]
            }
          }
        }
      ]
    }
  }
}

private_lambda_open_egress := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "mode": "managed",
          "values": {
            "vpc_config": [
              {}
            ]
          }
        },
        {
          "address": "aws_subnet.private[0]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_subnet.private[1]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_security_group.lambda",
          "mode": "managed",
          "values": {
            "egress": [
              {
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_blocks": [
                  "0.0.0.0/0"
                ],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "self": false
              }
            ]
          }
        },
        {
          "address": "aws_vpc_endpoint.s3",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        },
        {
          "address": "aws_vpc_endpoint.dynamodb",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "expressions": {
            "vpc_config": [
              {
                "subnet_ids": {
                  "references": [
                    "aws_subnet.private"
                  ]
                },
                "security_group_ids": {
                  "references": [
                    "aws_security_group.lambda.id"
                  ]
                }
              }
            ]
          }
        },
        {
          "address": "aws_security_group.lambda",
          "expressions": {
            "egress": {
              "references": [
                "aws_vpc_endpoint.s3.prefix_list_id",
                "aws_vpc_endpoint.s3",
                "aws_vpc_endpoint.dynamodb.prefix_list_id",
                "aws_vpc_endpoint.dynamodb"
              ]
            }
          }
        }
      ]
    }
  }
}

private_lambda_declared_ingress := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "mode": "managed",
          "values": {
            "vpc_config": [
              {}
            ]
          }
        },
        {
          "address": "aws_subnet.private[0]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_subnet.private[1]",
          "mode": "managed",
          "values": {
            "map_public_ip_on_launch": false
          }
        },
        {
          "address": "aws_security_group.lambda",
          "mode": "managed",
          "values": {
            "egress": [
              {
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "self": false
              }
            ]
          }
        },
        {
          "address": "aws_vpc_endpoint.s3",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        },
        {
          "address": "aws_vpc_endpoint.dynamodb",
          "mode": "managed",
          "values": {
            "vpc_endpoint_type": "Gateway"
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_lambda_function.intake",
          "expressions": {
            "vpc_config": [
              {
                "subnet_ids": {
                  "references": [
                    "aws_subnet.private"
                  ]
                },
                "security_group_ids": {
                  "references": [
                    "aws_security_group.lambda.id"
                  ]
                }
              }
            ]
          }
        },
        {
          "address": "aws_security_group.lambda",
          "expressions": {
            "egress": {
              "references": [
                "aws_vpc_endpoint.s3.prefix_list_id",
                "aws_vpc_endpoint.s3",
                "aws_vpc_endpoint.dynamodb.prefix_list_id",
                "aws_vpc_endpoint.dynamodb"
              ]
            },
            "ingress": {
              "references": [
                "aws_security_group.other.id"
              ]
            }
          }
        }
      ]
    }
  }
}

test_private_lambda_compliant if {
    count(main.network_denials) == 0 with input as private_lambda_good
}

test_private_lambda_noncompliant if {
    count(main.network_denials) > 0 with input as private_lambda_bad
}

test_private_lambda_missing_fails if {
    count(main.network_denials) > 0 with input as {}
}

test_private_lambda_wrong_endpoint_fails if {
    count(main.network_denials) > 0 with input as private_lambda_wrong_reference
}

test_private_lambda_open_egress_fails if {
    count(main.network_denials) > 0 with input as private_lambda_open_egress
}

test_private_lambda_declared_ingress_fails if {
    count(main.network_denials) > 0 with input as private_lambda_declared_ingress
}
