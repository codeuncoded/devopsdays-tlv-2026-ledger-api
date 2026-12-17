package lab.gate_test

import rego.v1

# Shared base: a fully valid DEV input (all DEV checks pass)
valid_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "key",
			"predicate": {"failed": 0},
		},
	],
}

# Shared base: a fully valid STAGING input (all checks pass)
valid_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "key",
			"predicate": {"failed": 0},
		},
		{
			"kind": "security-scan",
			"verified": true,
			"signer": "key",
			"predicate": {"critical": 0, "high": 0},
		},
	],
}

# (1) no verified build-identity — deny
test_deny_no_build_identity if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/evidence", "value": [
		{"kind": "build-identity", "verified": false, "signer": "key", "predicate": {"signatureVerified": true, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "key", "predicate": {"failed": 0}},
	]}])
	d := data.lab.gate.deny with input as inp
	"no verified build-identity evidence" in d
}

# (1) with verified build-identity — not denied for this reason
test_allow_build_identity_present if {
	d := data.lab.gate.deny with input as valid_dev
	not "no verified build-identity evidence" in d
}

# (2) signatureVerified false — deny
test_deny_signature_not_verified if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/evidence/0/predicate/signatureVerified", "value": false}])
	d := data.lab.gate.deny with input as inp
	"build-identity: signatureVerified is false" in d
}

# (2) signatureVerified true — not denied for this reason
test_allow_signature_verified if {
	d := data.lab.gate.deny with input as valid_dev
	not "build-identity: signatureVerified is false" in d
}

# (3) tree mismatch — deny
test_deny_tree_mismatch if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/evidence/0/predicate/tree", "value": "wrong"}])
	d := data.lab.gate.deny with input as inp
	"build-identity: tree does not match expected" in d
}

# (3) tree matches — not denied for this reason
test_allow_tree_matches if {
	d := data.lab.gate.deny with input as valid_dev
	not "build-identity: tree does not match expected" in d
}

# (4a) no verified unit-test — deny
test_deny_no_unit_test if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/evidence/1/verified", "value": false}])
	d := data.lab.gate.deny with input as inp
	"no verified unit-test evidence" in d
}

# (4a) unit-test present — not denied for this reason
test_allow_unit_test_present if {
	d := data.lab.gate.deny with input as valid_dev
	not "no verified unit-test evidence" in d
}

# (4b) unit-test failures — deny
test_deny_unit_test_failed if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/evidence/1/predicate/failed", "value": 1}])
	d := data.lab.gate.deny with input as inp
	"unit-test: failed > 0" in d
}

# (4b) unit-test no failures — not denied for this reason
test_allow_unit_test_no_failures if {
	d := data.lab.gate.deny with input as valid_dev
	not "unit-test: failed > 0" in d
}

# (5a) STAGING missing security-scan — deny
test_deny_staging_no_scan if {
	inp := json.patch(valid_dev, [{"op": "replace", "path": "/stage", "value": "STAGING"}])
	d := data.lab.gate.deny with input as inp
	"STAGING requires a verified security-scan" in d
}

# (5a) STAGING with verified scan — not denied for this reason
test_allow_staging_scan_present if {
	d := data.lab.gate.deny with input as valid_staging
	not "STAGING requires a verified security-scan" in d
}

# (5b) STAGING critical findings — deny
test_deny_staging_critical if {
	inp := json.patch(valid_staging, [{"op": "replace", "path": "/evidence/2/predicate/critical", "value": 1}])
	d := data.lab.gate.deny with input as inp
	"security-scan: critical > 0" in d
}

# (5b) STAGING zero criticals — not denied for this reason
test_allow_staging_no_critical if {
	d := data.lab.gate.deny with input as valid_staging
	not "security-scan: critical > 0" in d
}

# Shared base: a fully valid PROD input (all checks pass)
valid_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "key",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "key",
			"predicate": {"failed": 0},
		},
		{
			"kind": "security-scan",
			"verified": true,
			"signer": "key",
			"predicate": {"critical": 0, "high": 0},
		},
		{
			"kind": "release-approval",
			"verified": true,
			"signer": "key",
			"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
		},
	],
}

# (6a) PROD missing release-approval — deny
test_deny_prod_no_approval if {
	inp := json.patch(valid_prod, [{"op": "replace", "path": "/evidence", "value": [
		{"kind": "build-identity", "verified": true, "signer": "key", "predicate": {"signatureVerified": true, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "key", "predicate": {"failed": 0}},
		{"kind": "security-scan", "verified": true, "signer": "key", "predicate": {"critical": 0, "high": 0}},
	]}])
	d := data.lab.gate.deny with input as inp
	"PROD requires a verified release-approval" in d
}

# (6a) PROD with verified release-approval — not denied for this reason
test_allow_prod_approval_present if {
	d := data.lab.gate.deny with input as valid_prod
	not "PROD requires a verified release-approval" in d
}

# (6b) PROD approval with wrong role — deny
test_deny_prod_wrong_role if {
	inp := json.patch(valid_prod, [{"op": "replace", "path": "/evidence/3/predicate/role", "value": "Developer"}])
	d := data.lab.gate.deny with input as inp
	"PROD release-approval: role must be Release Manager" in d
}

# (6b) PROD approval with correct role — not denied for this reason
test_allow_prod_correct_role if {
	d := data.lab.gate.deny with input as valid_prod
	not "PROD release-approval: role must be Release Manager" in d
}

# Overall: valid DEV input allows
test_allow_dev if {
	data.lab.gate.allow with input as valid_dev
}

# Overall: valid STAGING input allows
test_allow_staging if {
	data.lab.gate.allow with input as valid_staging
}

# Overall: valid PROD input allows
test_allow_prod if {
	data.lab.gate.allow with input as valid_prod
}
