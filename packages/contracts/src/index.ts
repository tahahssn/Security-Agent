import { z } from "zod";
import crypto from "node:crypto";

// ==========================================
// 1. Stable Reason Codes (API_SPEC.md)
// ==========================================
export const REASON_CODES = {
  UNAUTHENTICATED: "UNAUTHENTICATED",
  AGENT_DISABLED: "AGENT_DISABLED",
  AGENT_REVOKED: "AGENT_REVOKED",
  UNKNOWN_TOOL: "UNKNOWN_TOOL",
  TOOL_NOT_REGISTERED: "TOOL_NOT_REGISTERED",
  TOOL_DISABLED: "TOOL_DISABLED",
  TOOL_SCHEMA_MISMATCH: "TOOL_SCHEMA_MISMATCH",
  INVALID_ARGUMENTS: "INVALID_ARGUMENTS",
  CONTRACT_NOT_FOUND: "CONTRACT_NOT_FOUND",
  CONTRACT_EXPIRED: "CONTRACT_EXPIRED",
  CONTRACT_REVOKED: "CONTRACT_REVOKED",
  NO_MATCHING_ALLOW_RULE: "NO_MATCHING_ALLOW_RULE",
  EXPLICIT_DENY_RULE: "EXPLICIT_DENY_RULE",
  REQUIRE_APPROVAL_RULE: "REQUIRE_APPROVAL_RULE",
  MATCHED_ALLOW_RULE: "MATCHED_ALLOW_RULE",
  RESOURCE_OUTSIDE_CONTRACT: "RESOURCE_OUTSIDE_CONTRACT",
  RECIPIENT_NOT_ALLOWED: "RECIPIENT_NOT_ALLOWED",
  OUTPUT_LOCATION_NOT_ALLOWED: "OUTPUT_LOCATION_NOT_ALLOWED",
  CAPABILITY_MISSING: "CAPABILITY_MISSING",
  CAPABILITY_EXPIRED: "CAPABILITY_EXPIRED",
  CAPABILITY_REVOKED: "CAPABILITY_REVOKED",
  CAPABILITY_SCOPE_MISMATCH: "CAPABILITY_SCOPE_MISMATCH",
  CAPABILITY_MAX_USES_EXCEEDED: "CAPABILITY_MAX_USES_EXCEEDED",
  DELEGATION_SCOPE_ESCALATION: "DELEGATION_SCOPE_ESCALATION",
  TENANT_MISMATCH: "TENANT_MISMATCH",
  PRINCIPAL_MISMATCH: "PRINCIPAL_MISMATCH",
  AUDIENCE_MISMATCH: "AUDIENCE_MISMATCH",
  APPROVAL_REQUIRED: "APPROVAL_REQUIRED",
  APPROVAL_NOT_FOUND: "APPROVAL_NOT_FOUND",
  APPROVAL_NOT_APPROVED: "APPROVAL_NOT_APPROVED",
  APPROVAL_EXPIRED: "APPROVAL_EXPIRED",
  APPROVAL_REPLAY_DETECTED: "APPROVAL_REPLAY_DETECTED",
  ARGUMENTS_DIGEST_MISMATCH: "ARGUMENTS_DIGEST_MISMATCH",
  OPA_UNAVAILABLE: "OPA_UNAVAILABLE",
  OPA_TIMEOUT: "OPA_TIMEOUT",
  OPA_MALFORMED_OUTPUT: "OPA_MALFORMED_OUTPUT",
  DATABASE_UNAVAILABLE: "DATABASE_UNAVAILABLE",
  INTERNAL_AUTHORIZATION_ERROR: "INTERNAL_AUTHORIZATION_ERROR",
} as const;

export type ReasonCode = (typeof REASON_CODES)[keyof typeof REASON_CODES];

export const ReasonCodeSchema = z.nativeEnum(REASON_CODES as any);

// ==========================================
// 2. Decision Enum
// ==========================================
export const DECISION_ENUM = {
  ALLOW: "ALLOW",
  DENY: "DENY",
  REQUIRE_APPROVAL: "REQUIRE_APPROVAL",
} as const;

export type Decision = (typeof DECISION_ENUM)[keyof typeof DECISION_ENUM];

export const DecisionSchema = z.enum(["ALLOW", "DENY", "REQUIRE_APPROVAL"]);

// ==========================================
// 3. Canonical Domain Entities
// ==========================================

export const TenantSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(1),
  status: z.enum(["active", "suspended"]),
  created_at: z.string().datetime(),
});
export type Tenant = z.infer<typeof TenantSchema>;

export const UserRoleSchema = z.enum(["owner", "admin", "approver", "developer", "viewer"]);
export type UserRole = z.infer<typeof UserRoleSchema>;

export const UserSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  external_subject: z.string().min(1),
  email: z.string().email().nullable().optional(),
  role: UserRoleSchema,
  status: z.enum(["active", "disabled"]),
  created_at: z.string().datetime(),
});
export type User = z.infer<typeof UserSchema>;

export const AgentSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  name: z.string().min(1),
  runtime_type: z.string().min(1),
  credential_hash: z.string(), // Hex string of sha256
  status: z.enum(["active", "disabled", "revoked"]),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
});
export type Agent = z.infer<typeof AgentSchema>;

export const PrincipalTypeSchema = z.enum(["agent", "user", "system"]);
export type PrincipalType = z.infer<typeof PrincipalTypeSchema>;

export const PrincipalSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  type: PrincipalTypeSchema,
  name: z.string(),
  role: z.string().optional(),
});
export type Principal = z.infer<typeof PrincipalSchema>;

export const McpServerTransportSchema = z.enum(["stdio", "streamable_http"]);
export type McpServerTransport = z.infer<typeof McpServerTransportSchema>;

export const McpServerSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  name: z.string().min(1),
  transport: McpServerTransportSchema,
  endpoint: z.string().nullable().optional(),
  credential_secret_ref: z.string().nullable().optional(),
  identity_fingerprint: z.string().nullable().optional(),
  status: z.enum(["active", "disabled"]),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
});
export type McpServer = z.infer<typeof McpServerSchema>;

export const McpToolSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  server_id: z.string().uuid(),
  tool_name: z.string().min(1),
  schema_json: z.record(z.string(), z.unknown()),
  schema_hash: z.string(),
  action_key: z.string().min(1),
  resource_mapping_key: z.string().min(1),
  enabled: z.boolean(),
  discovered_at: z.string().datetime(),
});
export type McpTool = z.infer<typeof McpToolSchema>;

// Action & Resource
export const ActionSchema = z.string().min(1);
export type Action = z.infer<typeof ActionSchema>;

export const ResourceSchema = z.string().min(1);
export type Resource = z.infer<typeof ResourceSchema>;

// Trusted Execution Context
export const TrustedExecutionContextSchema = z.object({
  correlation_id: z.string().uuid(),
  environment: z.enum(["production", "staging", "development", "sandbox"]),
  caller_ip: z.string().optional(),
  caller_type: PrincipalTypeSchema,
  timestamp: z.string().datetime(),
  gateway_instance_id: z.string().optional(),
});
export type TrustedExecutionContext = z.infer<typeof TrustedExecutionContextSchema>;

// ==========================================
// 4. Intent Contract & Rules
// ==========================================

export const RuleEffectSchema = z.enum(["allow", "deny", "require_approval"]);
export type RuleEffect = z.infer<typeof RuleEffectSchema>;

export const RuleConditionsSchema = z.object({
  allowed_recipients: z.array(z.string()).optional(),
  denied_recipients: z.array(z.string()).optional(),
  output_prefix: z.string().optional(),
});
export type RuleConditions = z.infer<typeof RuleConditionsSchema>;

export const ContractRuleSchema = z.object({
  effect: RuleEffectSchema,
  action: z.string(), // Exact string or wildcard '*'
  resource: z.string(), // URI / path pattern e.g. 'sandbox://reports/*'
  conditions: RuleConditionsSchema.optional(),
  description: z.string().optional(),
});
export type ContractRule = z.infer<typeof ContractRuleSchema>;

export const IntentContractDocumentSchema = z.object({
  contract_id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  agent_id: z.string().uuid(),
  version: z.number().int().positive(),
  rules: z.array(ContractRuleSchema),
  expires_at: z.string().datetime().nullable().optional(),
  description: z.string().optional(),
});
export type IntentContractDocument = z.infer<typeof IntentContractDocumentSchema>;

export const ContractStatusSchema = z.enum(["draft", "active", "revoked"]);
export type ContractStatus = z.infer<typeof ContractStatusSchema>;

export const ContractVersionStatusSchema = z.enum(["draft", "validated", "published", "superseded"]);
export type ContractVersionStatus = z.infer<typeof ContractVersionStatusSchema>;

export const ContractSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  name: z.string().min(1),
  status: ContractStatusSchema,
  created_by: z.string().uuid().nullable().optional(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
});
export type Contract = z.infer<typeof ContractSchema>;

export const ContractVersionSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  contract_id: z.string().uuid(),
  version: z.number().int().positive(),
  schema_version: z.number().int().positive(),
  document: IntentContractDocumentSchema,
  document_hash: z.string(),
  status: ContractVersionStatusSchema,
  published_at: z.string().datetime().nullable().optional(),
  created_at: z.string().datetime(),
});
export type ContractVersion = z.infer<typeof ContractVersionSchema>;

// ==========================================
// 5. Capability Schema
// ==========================================

export const CapabilityResourceConstraintSchema = z.object({
  prefix: z.string().optional(),
  exact: z.string().optional(),
  pattern: z.string().optional(),
});
export type CapabilityResourceConstraint = z.infer<typeof CapabilityResourceConstraintSchema>;

export const CapabilitySchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  token_hash: z.string(), // Hex string of sha256(token + pepper)
  issuer_type: z.string(),
  issuer_id: z.string(),
  subject_agent_id: z.string().uuid(),
  audience: z.string(),
  actions: z.array(z.string()),
  resource_constraints: CapabilityResourceConstraintSchema,
  parent_capability_id: z.string().uuid().nullable().optional(),
  contract_version_id: z.string().uuid(),
  expires_at: z.string().datetime(),
  revoked_at: z.string().datetime().nullable().optional(),
  max_uses: z.number().int().positive().nullable().optional(),
  uses: z.number().int().nonnegative().default(0),
  created_at: z.string().datetime(),
});
export type Capability = z.infer<typeof CapabilitySchema>;

// ==========================================
// 6. Approval Schema
// ==========================================

export const ApprovalStatusSchema = z.enum([
  "pending",
  "approved",
  "rejected",
  "expired",
  "consumed",
  "cancelled",
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const ApprovalSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  requesting_agent_id: z.string().uuid(),
  approver_user_id: z.string().uuid().nullable().optional(),
  action_key: z.string(),
  resource_ref: z.string(),
  arguments_digest: z.string(),
  policy_version_id: z.string().uuid(),
  status: ApprovalStatusSchema,
  expires_at: z.string().datetime(),
  decided_at: z.string().datetime().nullable().optional(),
  consumed_at: z.string().datetime().nullable().optional(),
  idempotency_key: z.string(),
  created_at: z.string().datetime(),
});
export type Approval = z.infer<typeof ApprovalSchema>;

// ==========================================
// 7. Authorization Input and Decision
// ==========================================

export const AuthorizationInputSchema = z.object({
  action: z.string(),
  resource: z.string(),
  arguments: z.record(z.string(), z.unknown()).optional(),
  arguments_digest: z.string().optional(),
  identity: z.object({
    tenant_id: z.string().uuid(),
    agent_id: z.string().uuid(),
    principal_id: z.string().uuid(),
    principal_type: PrincipalTypeSchema.optional(),
  }),
  context: z.object({
    correlation_id: z.string().uuid(),
    environment: z.string(),
    caller_type: z.string(),
    timestamp: z.string().datetime(),
  }),
  contract: z.object({
    contract_id: z.string().uuid(),
    version: z.number().int().positive(),
    tenant_id: z.string().uuid(),
    agent_id: z.string().uuid(),
    status: z.string(),
    expires_at: z.string().datetime().nullable().optional(),
    rules: z.array(ContractRuleSchema),
  }),
  capability: z
    .object({
      id: z.string().uuid(),
      actions: z.array(z.string()),
      resource_constraints: CapabilityResourceConstraintSchema,
      audience: z.string(),
      expires_at: z.string().datetime().nullable().optional(),
      revoked: z.boolean(),
    })
    .nullable()
    .optional(),
  approval: z
    .object({
      id: z.string().uuid(),
      status: ApprovalStatusSchema,
      action_key: z.string(),
      resource_ref: z.string(),
      arguments_digest: z.string(),
      expires_at: z.string().datetime(),
      consumed_at: z.string().datetime().nullable().optional(),
    })
    .nullable()
    .optional(),
});
export type AuthorizationInput = z.infer<typeof AuthorizationInputSchema>;

export const AuthorizationDecisionSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  correlation_id: z.string().uuid(),
  agent_id: z.string().uuid(),
  tool_id: z.string().uuid(),
  action_key: z.string(),
  resource_ref: z.string(),
  decision: DecisionSchema,
  reason_codes: z.array(z.string()),
  contract_version_id: z.string().uuid().nullable().optional(),
  capability_id: z.string().uuid().nullable().optional(),
  input_digest: z.string(),
  pdp_latency_ms: z.number().int().nonnegative().nullable().optional(),
  execution_allowed: z.boolean(),
  evaluated_at: z.string().datetime(),
});
export type AuthorizationDecision = z.infer<typeof AuthorizationDecisionSchema>;

// ==========================================
// 8. Execution Record Schema
// ==========================================

export const ExecutionStatusSchema = z.enum(["started", "succeeded", "failed", "unknown"]);
export type ExecutionStatus = z.infer<typeof ExecutionStatusSchema>;

export const ExecutionRecordSchema = z.object({
  id: z.string().uuid(),
  tenant_id: z.string().uuid(),
  decision_id: z.string().uuid(),
  approval_id: z.string().uuid().nullable().optional(),
  idempotency_key: z.string(),
  status: ExecutionStatusSchema,
  downstream_request_id: z.string().nullable().optional(),
  result_digest: z.string().nullable().optional(),
  error_code: z.string().nullable().optional(),
  started_at: z.string().datetime(),
  completed_at: z.string().datetime().nullable().optional(),
});
export type ExecutionRecord = z.infer<typeof ExecutionRecordSchema>;

// ==========================================
// 9. Audit Event Schema
// ==========================================

export const AuditEventSchema = z.object({
  id: z.string().optional(),
  tenant_id: z.string().uuid(),
  event_type: z.string(),
  actor_type: z.string(),
  actor_id: z.string(),
  entity_type: z.string(),
  entity_id: z.string(),
  correlation_id: z.string().uuid().nullable().optional(),
  event_data_redacted: z.record(z.string(), z.unknown()),
  previous_hash: z.string().nullable().optional(),
  event_hash: z.string(),
  created_at: z.string().datetime(),
});
export type AuditEvent = z.infer<typeof AuditEventSchema>;

// ==========================================
// 10. Canonical Digest & Hashing Utilities
// ==========================================

/**
 * Deterministically sorts object keys recursively for canonical JSON representation.
 */
export function canonicalJsonStringify(obj: unknown): string {
  if (obj === null || typeof obj !== "object") {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return "[" + obj.map((item) => canonicalJsonStringify(item)).join(",") + "]";
  }
  const keys = Object.keys(obj as Record<string, unknown>).sort();
  const entries = keys.map(
    (k) => JSON.stringify(k) + ":" + canonicalJsonStringify((obj as Record<string, unknown>)[k])
  );
  return "{" + entries.join(",") + "}";
}

export function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

export function hashContractDocument(doc: IntentContractDocument): string {
  return sha256Hex(canonicalJsonStringify(doc));
}

export function hashArguments(args: Record<string, unknown>): string {
  return sha256Hex(canonicalJsonStringify(args));
}

export function hashInput(input: AuthorizationInput): string {
  return sha256Hex(canonicalJsonStringify(input));
}

export function hashAuditEvent(previousHash: string | null | undefined, data: Record<string, unknown>, createdAt: string): string {
  return sha256Hex(
    canonicalJsonStringify({
      previous_hash: previousHash ?? null,
      created_at: createdAt,
      data,
    })
  );
}
