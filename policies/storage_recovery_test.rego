package main_test

import rego.v1
import data.main

storage_recovery_good := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.uploads",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket.evidence",
          "mode": "managed",
          "values": {
            "object_lock_enabled": true
          }
        },
        {
          "address": "aws_s3_bucket_versioning.uploads",
          "mode": "managed",
          "values": {
            "versioning_configuration": [
              {
                "status": "Enabled"
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_versioning.evidence",
          "mode": "managed",
          "values": {
            "versioning_configuration": [
              {
                "status": "Enabled"
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_object_lock_configuration.evidence",
          "mode": "managed",
          "values": {
            "object_lock_enabled": "Enabled",
            "rule": [
              {
                "default_retention": [
                  {
                    "mode": "GOVERNANCE",
                    "days": 30
                  }
                ]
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
          "address": "aws_s3_bucket_versioning.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_versioning.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_object_lock_configuration.evidence",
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

storage_recovery_bad := {
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_s3_bucket.uploads",
          "mode": "managed",
          "values": {}
        },
        {
          "address": "aws_s3_bucket.evidence",
          "mode": "managed",
          "values": {
            "object_lock_enabled": true
          }
        },
        {
          "address": "aws_s3_bucket_versioning.uploads",
          "mode": "managed",
          "values": {
            "versioning_configuration": [
              {
                "status": "Suspended"
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_versioning.evidence",
          "mode": "managed",
          "values": {
            "versioning_configuration": [
              {
                "status": "Enabled"
              }
            ]
          }
        },
        {
          "address": "aws_s3_bucket_object_lock_configuration.evidence",
          "mode": "managed",
          "values": {
            "object_lock_enabled": "Enabled",
            "rule": [
              {
                "default_retention": [
                  {
                    "mode": "GOVERNANCE",
                    "days": 30
                  }
                ]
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
          "address": "aws_s3_bucket_versioning.uploads",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.uploads.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_versioning.evidence",
          "expressions": {
            "bucket": {
              "references": [
                "aws_s3_bucket.evidence.id"
              ]
            }
          }
        },
        {
          "address": "aws_s3_bucket_object_lock_configuration.evidence",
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

test_storage_recovery_compliant if {
    count(main.recovery_denials) == 0 with input as storage_recovery_good
}

test_storage_recovery_noncompliant if {
    count(main.recovery_denials) > 0 with input as storage_recovery_bad
}

test_storage_recovery_missing_fails if {
    count(main.recovery_denials) > 0 with input as {}
}
