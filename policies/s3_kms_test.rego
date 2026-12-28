package main_test

import rego.v1
import data.main

s3_kms_good := {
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
          "address": "aws_s3_bucket.uploads",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
          "mode": "managed",
          "values": {
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "sse_algorithm": "aws:kms"
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.uploads",
          "mode": "managed",
          "values": {
            "block_public_acls": true,
            "block_public_policy": true,
            "ignore_public_acls": true,
            "restrict_public_buckets": true
          }
        },
        {
          "address": "aws_s3_bucket.evidence",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.evidence",
          "mode": "managed",
          "values": {
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "sse_algorithm": "aws:kms"
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.evidence",
          "mode": "managed",
          "values": {
            "block_public_acls": true,
            "block_public_policy": true,
            "ignore_public_acls": true,
            "restrict_public_buckets": true
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            },
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "kms_master_key_id": {
                      "references": [
                        "aws_kms_key.capstone.arn"
                      ]
                    }
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            },
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "kms_master_key_id": {
                      "references": [
                        "aws_kms_key.capstone.arn"
                      ]
                    }
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            }
          }
        }
      ]
    }
  }
}

s3_kms_bad := {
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
          "address": "aws_s3_bucket.uploads",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
          "mode": "managed",
          "values": {
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "sse_algorithm": "AES256"
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.uploads",
          "mode": "managed",
          "values": {
            "block_public_acls": true,
            "block_public_policy": true,
            "ignore_public_acls": true,
            "restrict_public_buckets": true
          }
        },
        {
          "address": "aws_s3_bucket.evidence",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.evidence",
          "mode": "managed",
          "values": {
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "sse_algorithm": "aws:kms"
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.evidence",
          "mode": "managed",
          "values": {
            "block_public_acls": true,
            "block_public_policy": true,
            "ignore_public_acls": true,
            "restrict_public_buckets": true
          }
        }
      ]
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            },
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "kms_master_key_id": {
                      "references": [
                        "aws_kms_key.capstone.arn"
                      ]
                    }
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_server_side_encryption_configuration.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            },
            "rule": [
              {
                "apply_server_side_encryption_by_default": [
                  {
                    "kms_master_key_id": {
                      "references": [
                        "aws_kms_key.capstone.arn"
                      ]
                    }
                  }
                ]
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_public_access_block.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            }
          }
        }
      ]
    }
  }
}

test_s3_kms_compliant if {
    count(main.s3_kms_denials) == 0 with input as s3_kms_good
}

test_s3_kms_noncompliant if {
    count(main.s3_kms_denials) > 0 with input as s3_kms_bad
}

test_s3_kms_missing_fails if {
    count(main.s3_kms_denials) > 0 with input as {}
}
