package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# helper: verified evidence records for a given kind
ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# (1) no verified build-identity
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# (2) build-identity signatureVerified is false
deny contains "build-identity: signatureVerified is false" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

# (3) build-identity tree mismatch
deny contains "build-identity: tree does not match expected" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# (4a) no verified unit-test
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# (4b) unit-test has failures
deny contains "unit-test: failed > 0" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# (5a) STAGING: no verified security-scan
deny contains "STAGING requires a verified security-scan" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# (5b) STAGING: critical findings
deny contains "security-scan: critical > 0" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# (6a) PROD: no verified release-approval
required_role := "Release Manager"

deny contains "PROD requires a verified release-approval" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

# (6b) PROD: no approval with the required role
has_approval_from_release_manager if {
	some a in ev("release-approval")
	a.predicate.role == required_role
}

deny contains "PROD release-approval: role must be Release Manager" if {
	input.stage == "PROD"
	not has_approval_from_release_manager
}
