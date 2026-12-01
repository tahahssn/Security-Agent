package boundary.authz

import rego.v1

default decision := {
  "decision": "DENY",
  "reason_codes": ["NO_MATCHING_ALLOW_RULE"],
  "execution_allowed": false,
}

# 1. Tenant mismatch
decision := {
  "decision": "DENY",
  "reason_codes": ["TENANT_MISMATCH"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id != input.contract.tenant_id
}

# 2. Agent / Principal mismatch
decision := {
  "decision": "DENY",
  "reason_codes": ["PRINCIPAL_MISMATCH"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id != input.contract.agent_id
}

# 3. Contract expired or revoked
decision := {
  "decision": "DENY",
  "reason_codes": ["CONTRACT_EXPIRED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  contract_is_expired
}

decision := {
  "decision": "DENY",
  "reason_codes": ["CONTRACT_REVOKED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  input.contract.status == "revoked"
}

# 4. Explicit Deny rule matches (Deny overrides everything)
decision := {
  "decision": "DENY",
  "reason_codes": ["EXPLICIT_DENY_RULE"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  explicit_deny_rule_match
}

# 4b. Condition denials (Recipient & Output Location)
decision := {
  "decision": "DENY",
  "reason_codes": ["OUTPUT_LOCATION_NOT_ALLOWED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_rule_match
  output_location_violation
}

decision := {
  "decision": "DENY",
  "reason_codes": ["RECIPIENT_NOT_ALLOWED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_rule_match
  not output_location_violation
  recipient_violation
}

# 5. Capability checks
decision := {
  "decision": "DENY",
  "reason_codes": ["CAPABILITY_REVOKED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  capability_is_revoked
}

decision := {
  "decision": "DENY",
  "reason_codes": ["CAPABILITY_EXPIRED"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not capability_is_revoked
  capability_is_expired
}

decision := {
  "decision": "DENY",
  "reason_codes": ["CAPABILITY_SCOPE_MISMATCH"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not capability_is_revoked
  not capability_is_expired
  capability_scope_mismatch
}

# 6. Approval checks (only when require_approval_match and prior guards pass)
has_approval if {
  is_object(input.approval)
}

decision := {
  "decision": "DENY",
  "reason_codes": ["APPROVAL_REPLAY_DETECTED"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  has_approval
  input.approval.status == "consumed"
}

decision := {
  "decision": "DENY",
  "reason_codes": ["ARGUMENTS_DIGEST_MISMATCH"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  has_approval
  input.approval.status != "consumed"
  is_string(input.arguments_digest)
  input.approval.arguments_digest != input.arguments_digest
}

decision := {
  "decision": "DENY",
  "reason_codes": ["APPROVAL_EXPIRED"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  has_approval
  input.approval.status != "consumed"
  arguments_digest_ok
  input.context.timestamp > input.approval.expires_at
}

decision := {
  "decision": "DENY",
  "reason_codes": ["APPROVAL_REJECTED"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  has_approval
  input.approval.status == "rejected"
  arguments_digest_ok
  input.context.timestamp <= input.approval.expires_at
}

# 7. Require Approval rule matches
decision := {
  "decision": "ALLOW",
  "reason_codes": ["MATCHED_ALLOW_RULE", "APPROVED_BY_HUMAN"],
  "execution_allowed": true,
} if {
  base_guards_pass
  require_approval_match
  approval_is_valid
}

decision := {
  "decision": "REQUIRE_APPROVAL",
  "reason_codes": ["REQUIRE_APPROVAL_RULE"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  not has_approval
}

decision := {
  "decision": "REQUIRE_APPROVAL",
  "reason_codes": ["REQUIRE_APPROVAL_RULE"],
  "execution_allowed": false,
} if {
  base_guards_pass
  require_approval_match
  has_approval
  input.approval.status == "pending"
  arguments_digest_ok
  input.context.timestamp <= input.approval.expires_at
}

# 8. Scoped Allow rule matches
decision := {
  "decision": "ALLOW",
  "reason_codes": ["MATCHED_ALLOW_RULE"],
  "execution_allowed": true,
} if {
  base_guards_pass
  not require_approval_match
  allow_match
}

base_guards_pass if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not capability_is_revoked
  not capability_is_expired
  not capability_scope_mismatch
}

arguments_digest_ok if {
  not is_string(input.arguments_digest)
}
arguments_digest_ok if {
  is_string(input.arguments_digest)
  input.approval.arguments_digest == input.arguments_digest
}

# Rule matching helpers
match_action(pattern, actual) if pattern == "*"
match_action(pattern, actual) if pattern == actual

match_resource(pattern, actual) if {
  not contains(actual, "..")
  pattern == "*"
}
match_resource(pattern, actual) if {
  not contains(actual, "..")
  pattern == actual
}
match_resource(pattern, actual) if {
  not contains(actual, "..")
  endswith(pattern, "*")
  prefix := substring(pattern, 0, count(pattern) - 1)
  startswith(actual, prefix)
}

match_recipient(pattern, actual) if lower(trim_space(pattern)) == "*"
match_recipient(pattern, actual) if lower(trim_space(pattern)) == lower(trim_space(actual))
match_recipient(pattern, actual) if {
  p := lower(trim_space(pattern))
  a := lower(trim_space(actual))
  startswith(p, "*@")
  domain := substring(p, 1, count(p) - 1)
  endswith(a, domain)
  contains(a, "@")
}

recipient_allowed(rule) if {
  not rule.conditions
}
recipient_allowed(rule) if {
  not rule.conditions.allowed_recipients
}
recipient_allowed(rule) if {
  count(rule.conditions.allowed_recipients) == 0
}
recipient_allowed(rule) if {
  is_string(input.arguments.recipient)
  some p in rule.conditions.allowed_recipients
  match_recipient(p, input.arguments.recipient)
}

recipient_denied(rule) if {
  rule.conditions.denied_recipients
  is_string(input.arguments.recipient)
  some p in rule.conditions.denied_recipients
  match_recipient(p, input.arguments.recipient)
}

output_location_allowed(rule) if {
  not rule.conditions
}
output_location_allowed(rule) if {
  not rule.conditions.output_prefix
}
output_location_allowed(rule) if {
  not input.arguments.output_path
}
output_location_allowed(rule) if {
  is_string(input.arguments.output_path)
  not contains(input.arguments.output_path, "..")
  startswith(input.arguments.output_path, rule.conditions.output_prefix)
}

conditions_satisfied(rule) if {
  recipient_allowed(rule)
  not recipient_denied(rule)
  output_location_allowed(rule)
}

explicit_deny_rule_match if {
  some rule in input.contract.rules
  rule.effect == "deny"
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
}

output_location_violation if {
  some rule in input.contract.rules
  rule.effect in ["allow", "require_approval"]
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  not output_location_allowed(rule)
}

recipient_violation if {
  some rule in input.contract.rules
  rule.effect in ["allow", "require_approval"]
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  output_location_allowed(rule)
  or_check_recipient_fail(rule)
}

or_check_recipient_fail(rule) if {
  not recipient_allowed(rule)
}
or_check_recipient_fail(rule) if {
  recipient_denied(rule)
}

explicit_deny_match if {
  explicit_deny_rule_match
}
explicit_deny_match if {
  output_location_violation
}
explicit_deny_match if {
  recipient_violation
}

require_approval_match if {
  some rule in input.contract.rules
  rule.effect == "require_approval"
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  conditions_satisfied(rule)
}

approval_is_valid if {
  has_approval
  input.approval.status == "approved"
  input.approval.action_key == input.action
  input.approval.resource_ref == input.resource
  arguments_digest_ok
  input.context.timestamp <= input.approval.expires_at
}

allow_match if {
  some rule in input.contract.rules
  rule.effect == "allow"
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  conditions_satisfied(rule)
}

contract_is_expired if {
  is_string(input.contract.expires_at)
  input.contract.expires_at != ""
  input.context.timestamp > input.contract.expires_at
}

capability_is_revoked if {
  is_object(input.capability)
  input.capability.revoked == true
}

capability_is_expired if {
  is_object(input.capability)
  is_string(input.capability.expires_at)
  input.capability.expires_at != ""
  input.context.timestamp > input.capability.expires_at
}

capability_scope_mismatch if {
  is_object(input.capability)
  not capability_action_allowed
}

capability_scope_mismatch if {
  is_object(input.capability)
  capability_action_allowed
  is_string(input.capability.resource_constraints.prefix)
  input.capability.resource_constraints.prefix != ""
  not startswith(input.resource, input.capability.resource_constraints.prefix)
}

capability_action_allowed if {
  some a in input.capability.actions
  match_action(a, input.action)
}
