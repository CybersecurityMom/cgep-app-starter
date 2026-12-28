package main

import rego.v1

# METADATA
# title: Storage versioning and evidence retention
# description: "GAP-04: object recovery and evidence retention"
# custom:
#   framework: HIPAA Security Rule
#   control_id: "164.308(a)(7)(ii)(A)"
#   severity: high
#   remediation: Enable versioning and preserve evidence using governance Object Lock for at least 30 days.

recovery_denials contains msg if {
    some name in ["uploads", "evidence"]
    not versioning_ok(name)
    msg := sprintf("[HIPAA 164.308(a)(7)(ii)(A)] GAP-04: %s bucket requires enabled versioning.", [name])
}

recovery_denials contains "[HIPAA 164.308(a)(7)(ii)(A)] GAP-04: evidence vault requires versioned Object Lock with at least 30 days of governance retention." if {
    not lock_ok
}

versioning_ok(name) if {
    bucket_address := sprintf("aws_s3_bucket.%s", [name])
    resource(bucket_address)
    address := sprintf("aws_s3_bucket_versioning.%s", [name])
    resource(address).values.versioning_configuration[0].status == "Enabled"
    references(address, "bucket", sprintf("%s.id", [bucket_address]))
}

lock_ok if {
    resource("aws_s3_bucket.evidence").values.object_lock_enabled == true
    lock := resource("aws_s3_bucket_object_lock_configuration.evidence").values
    lock.object_lock_enabled == "Enabled"
    lock.rule[0].default_retention[0].mode == "GOVERNANCE"
    lock.rule[0].default_retention[0].days >= 30
    references("aws_s3_bucket_object_lock_configuration.evidence", "bucket", "aws_s3_bucket.evidence.id")
    versioning_ok("evidence")
}

deny contains msg if {
    some msg in recovery_denials
}
