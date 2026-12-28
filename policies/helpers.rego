package main

import rego.v1

# Require the intended root-module resources, even when the plan has no changes.
# Configuration references handle values that Terraform will only know after apply.
resource(address) := r if {
    some r in object.get(input, ["planned_values", "root_module", "resources"], [])
    r.mode == "managed"
    r.address == address
}

configured(address) := r if {
    some r in object.get(input, ["configuration", "root_module", "resources"], [])
    r.address == address
}

references(address, attribute, expected) if {
    expr := configured(address).expressions
    walk(expr, [path, value])
    count(path) > 0
    path[count(path) - 1] == attribute
    some ref in value.references
    ref == expected
}

deny contains "[GRC-GATE] Input is not a complete, non-errored Terraform JSON plan." if {
    not valid_plan
}

valid_plan if {
    is_array(input.planned_values.root_module.resources)
    count(input.planned_values.root_module.resources) > 0
    is_array(input.configuration.root_module.resources)
    object.get(input, "errored", false) == false
    object.get(input, "complete", true) == true
}
