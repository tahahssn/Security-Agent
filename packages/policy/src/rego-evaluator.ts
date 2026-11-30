import {
  AuthorizationInput,
  AuthorizationInputSchema,
  Decision,
  DECISION_ENUM,
  REASON_CODES,
  ReasonCode,
} from "@boundary/contracts";

export interface EvaluatorResult {
  decision: Decision;
  reason_codes: string[];
  execution_allowed: boolean;
}

export function matchAction(pattern: string, actual: string): boolean {
  if (pattern === "*") return true;
  return pattern === actual;
}

export function matchResource(pattern: string, actual: string): boolean {
  if (pattern === "*") return true;
  if (pattern === actual) return true;
  if (pattern.endsWith("*")) {
    const prefix = pattern.slice(0, -1);
    return actual.startsWith(prefix);
  }
  return false;
}

/**
 * Deterministic reference implementation matching policies/boundary.rego.
 */
export function evaluateRegoDeterministic(inputRaw: unknown): EvaluatorResult {
  const parsed = AuthorizationInputSchema.safeParse(inputRaw);
  if (!parsed.success) {
    return {
      decision: DECISION_ENUM.DENY,
      reason_codes: [REASON_CODES.INVALID_ARGUMENTS],
      execution_allowed: false,
    };
  }

  const input: AuthorizationInput = parsed.data;

  // 1. Tenant mismatch
  if (input.identity.tenant_id !== input.contract.tenant_id) {
    return {
      decision: DECISION_ENUM.DENY,
      reason_codes: [REASON_CODES.TENANT_MISMATCH],
      execution_allowed: false,
    };
  }

  // 2. Agent mismatch
  if (input.identity.agent_id !== input.contract.agent_id) {
    return {
      decision: DECISION_ENUM.DENY,
      reason_codes: [REASON_CODES.PRINCIPAL_MISMATCH],
      execution_allowed: false,
    };
  }

  // 3. Contract status and expiry
  if (input.contract.status === "revoked") {
    return {
      decision: DECISION_ENUM.DENY,
      reason_codes: [REASON_CODES.CONTRACT_REVOKED],
      execution_allowed: false,
    };
  }

  if (input.contract.expires_at) {
    const expires = new Date(input.contract.expires_at).getTime();
    const current = new Date(input.context.timestamp).getTime();
    if (current > expires) {
      return {
        decision: DECISION_ENUM.DENY,
        reason_codes: [REASON_CODES.CONTRACT_EXPIRED],
        execution_allowed: false,
      };
    }
  }

  // 4. Explicit Deny rule check (Deny overrides everything)
  const explicitDeny = input.contract.rules.some(
    (r) =>
      r.effect === "deny" &&
      matchAction(r.action, input.action) &&
      matchResource(r.resource, input.resource)
  );

  if (explicitDeny) {
    return {
      decision: DECISION_ENUM.DENY,
      reason_codes: [REASON_CODES.EXPLICIT_DENY_RULE],
      execution_allowed: false,
    };
  }

  // 5. Capability checks (if provided)
  if (input.capability) {
    if (input.capability.revoked) {
      return {
        decision: DECISION_ENUM.DENY,
        reason_codes: [REASON_CODES.CAPABILITY_REVOKED],
        execution_allowed: false,
      };
    }

    if (input.capability.expires_at) {
      const capExpires = new Date(input.capability.expires_at).getTime();
      const current = new Date(input.context.timestamp).getTime();
      if (current > capExpires) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.CAPABILITY_EXPIRED],
          execution_allowed: false,
        };
      }
    }

    const actionAllowedByCap = input.capability.actions.some((a) => matchAction(a, input.action));
    if (!actionAllowedByCap) {
      return {
        decision: DECISION_ENUM.DENY,
        reason_codes: [REASON_CODES.CAPABILITY_SCOPE_MISMATCH],
        execution_allowed: false,
      };
    }

    if (input.capability.resource_constraints.prefix) {
      if (!input.resource.startsWith(input.capability.resource_constraints.prefix)) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.CAPABILITY_SCOPE_MISMATCH],
          execution_allowed: false,
        };
      }
    }
  }

  // 6. Require Approval rule check
  const requireApproval = input.contract.rules.some(
    (r) =>
      r.effect === "require_approval" &&
      matchAction(r.action, input.action) &&
      matchResource(r.resource, input.resource)
  );

  if (requireApproval) {
    if (input.approval) {
      if (input.approval.status === "consumed") {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.APPROVAL_REPLAY_DETECTED],
          execution_allowed: false,
        };
      }
      if (input.arguments_digest && input.approval.arguments_digest !== input.arguments_digest) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.ARGUMENTS_DIGEST_MISMATCH],
          execution_allowed: false,
        };
      }
      if (new Date(input.approval.expires_at).getTime() < new Date(input.context.timestamp).getTime()) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.APPROVAL_EXPIRED],
          execution_allowed: false,
        };
      }
      if (input.approval.status === "rejected") {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: ["APPROVAL_REJECTED"],
          execution_allowed: false,
        };
      }
      if (
        input.approval.status === "approved" &&
        input.approval.action_key === input.action &&
        input.approval.resource_ref === input.resource
      ) {
        return {
          decision: DECISION_ENUM.ALLOW,
          reason_codes: [REASON_CODES.MATCHED_ALLOW_RULE, "APPROVED_BY_HUMAN"],
          execution_allowed: true,
        };
      }
    }

    return {
      decision: DECISION_ENUM.REQUIRE_APPROVAL,
      reason_codes: [REASON_CODES.REQUIRE_APPROVAL_RULE],
      execution_allowed: false,
    };
  }

  // 7. Scoped Allow rule check
  const matchedAllow = input.contract.rules.some(
    (r) =>
      r.effect === "allow" &&
      matchAction(r.action, input.action) &&
      matchResource(r.resource, input.resource)
  );

  if (matchedAllow) {
    return {
      decision: DECISION_ENUM.ALLOW,
      reason_codes: [REASON_CODES.MATCHED_ALLOW_RULE],
      execution_allowed: true,
    };
  }

  // 8. Default Deny
  return {
    decision: DECISION_ENUM.DENY,
    reason_codes: [REASON_CODES.NO_MATCHING_ALLOW_RULE],
    execution_allowed: false,
  };
}
