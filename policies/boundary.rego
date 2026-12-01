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
  explicit_deny_match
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
  not explicit_deny_match
  not capability_is_revoked
  capability_is_expired
}

# 6. Approval checks
decision := {
  "decision": "DENY",
  "reason_codes": ["APPROVAL_REPLAY_DETECTED"],
  "execution_allowed": false,
} if {
  input.approval != null
  input.approval.status == "consumed"
}

decision := {
  "decision": "DENY",
  "reason_codes": ["ARGUMENTS_DIGEST_MISMATCH"],
  "execution_allowed": false,
} if {
  input.approval != null
  input.arguments_digest != null
  input.approval.arguments_digest != input.arguments_digest
}

decision := {
  "decision": "DENY",
  "reason_codes": ["APPROVAL_EXPIRED"],
  "execution_allowed": false,
} if {
  input.approval != null
  input.context.timestamp > input.approval.expires_at
}

# 7. Require Approval rule matches
decision := {
  "decision": "ALLOW",
  "reason_codes": ["MATCHED_ALLOW_RULE", "APPROVED_BY_HUMAN"],
  "execution_allowed": true,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not capability_is_revoked
  not capability_is_expired
  require_approval_match
  input.approval != null
  input.approval.status == "approved"
  input.approval.action_key == input.action
  input.approval.resource_ref == input.resource
  input.arguments_digest == input.approval.arguments_digest
  input.context.timestamp <= input.approval.expires_at
}

decision := {
  "decision": "REQUIRE_APPROVAL",
  "reason_codes": ["REQUIRE_APPROVAL_RULE"],
  "execution_allowed": false,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not capability_is_revoked
  not capability_is_expired
  require_approval_match
  not approval_is_valid
}

# 8. Scoped Allow rule matches
decision := {
  "decision": "ALLOW",
  "reason_codes": ["MATCHED_ALLOW_RULE"],
  "execution_allowed": true,
} if {
  input.identity.tenant_id == input.contract.tenant_id
  input.identity.agent_id == input.contract.agent_id
  not contract_is_expired
  input.contract.status != "revoked"
  not explicit_deny_match
  not require_approval_match
  not capability_is_revoked
  not capability_is_expired
  allow_match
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

explicit_deny_match if {
  some rule in input.contract.rules
  rule.effect == "deny"
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
}

explicit_deny_match if {
  some rule in input.contract.rules
  rule.effect in ["allow", "require_approval"]
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  not conditions_satisfied(rule)
}

require_approval_match if {
  some rule in input.contract.rules
  rule.effect == "require_approval"
  match_action(rule.action, input.action)
  match_resource(rule.resource, input.resource)
  conditions_satisfied(rule)
}

approval_is_valid if {
  input.approval != null
  input.approval.status == "approved"
  input.approval.action_key == input.action
  input.approval.resource_ref == input.resource
  input.arguments_digest == input.approval.arguments_digest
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
  input.contract.expires_at != null
  input.contract.expires_at != ""
  input.context.timestamp > input.contract.expires_at
}

capability_is_revoked if {
  input.capability != null
  input.capability.revoked == true
}

capability_is_expired if {
  input.capability != null
  input.capability.expires_at != null
  input.capability.expires_at != ""
  input.context.timestamp > input.capability.expires_at
}
