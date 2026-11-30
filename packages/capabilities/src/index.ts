import crypto from "node:crypto";
import {
  Capability,
  CapabilitySchema,
  CapabilityResourceConstraint,
  sha256Hex,
  REASON_CODES,
} from "@boundary/contracts";
import { DatabaseAdapter } from "@boundary/database";
import { Config, loadConfig } from "@boundary/config";

export interface IssueCapabilityParams {
  tenantId: string;
  agentId: string;
  issuerType: "user" | "system";
  issuerId: string;
  audience: string;
  actions: string[];
  resourceConstraints: CapabilityResourceConstraint;
  contractVersionId: string;
  expiresInSeconds?: number;
  maxUses?: number;
}

export interface CapabilityValidationResult {
  valid: boolean;
  capability?: Capability;
  error?: string;
  reasonCode?: string;
}

export class CapabilityService {
  private readonly db: DatabaseAdapter;
  private readonly tokenPepper: string;

  constructor(db: DatabaseAdapter, config: Config = loadConfig()) {
    this.db = db;
    this.tokenPepper = config.BOUNDARY_TOKEN_PEPPER;
  }

  /**
   * Hashes an opaque bearer token with the secure server-side pepper.
   * Only the hash is ever stored or queried.
   */
  public hashToken(rawToken: string): string {
    return sha256Hex(`${rawToken}:${this.tokenPepper}`);
  }

  /**
   * Issues an opaque, cryptographically random capability token.
   * Returns the raw token ONCE. It is never stored or retrievable again.
   */
  public async issue(params: IssueCapabilityParams): Promise<{ rawToken: string; capability: Capability }> {
    const rawTokenBytes = crypto.randomBytes(32);
    const rawToken = `cap_${rawTokenBytes.toString("hex")}`;
    const tokenHash = this.hashToken(rawToken);

    const now = new Date();
    const expiresIn = params.expiresInSeconds ?? 3600; // default 1 hour
    const expiresAt = new Date(now.getTime() + expiresIn * 1000).toISOString();

    const capRecord: Capability = {
      id: crypto.randomUUID(),
      tenant_id: params.tenantId,
      token_hash: tokenHash,
      issuer_type: params.issuerType,
      issuer_id: params.issuerId,
      subject_agent_id: params.agentId,
      audience: params.audience,
      actions: params.actions,
      resource_constraints: params.resourceConstraints,
      parent_capability_id: null,
      contract_version_id: params.contractVersionId,
      expires_at: expiresAt,
      revoked_at: null,
      max_uses: params.maxUses ?? null,
      uses: 0,
      created_at: now.toISOString(),
    };

    const saved = await this.db.capabilities.create(capRecord);
    return { rawToken, capability: saved };
  }

  /**
   * Validates a raw capability token on every invocation.
   */
  public async validateToken(
    rawToken: string,
    context: {
      tenantId: string;
      agentId: string;
      audience: string;
      action: string;
      resource: string;
    }
  ): Promise<CapabilityValidationResult> {
    const tokenHash = this.hashToken(rawToken);
    const capability = await this.db.capabilities.getByHash(tokenHash);

    if (!capability) {
      return {
        valid: false,
        error: "Capability token not found.",
        reasonCode: REASON_CODES.CAPABILITY_MISSING,
      };
    }

    // 1. Tenant binding
    if (capability.tenant_id !== context.tenantId) {
      return {
        valid: false,
        error: "Capability tenant mismatch.",
        reasonCode: REASON_CODES.TENANT_MISMATCH,
      };
    }

    // 2. Principal/agent binding
    if (capability.subject_agent_id !== context.agentId) {
      return {
        valid: false,
        error: "Capability agent binding mismatch.",
        reasonCode: REASON_CODES.PRINCIPAL_MISMATCH,
      };
    }

    // 3. Audience binding
    if (capability.audience !== context.audience) {
      return {
        valid: false,
        error: "Capability audience mismatch.",
        reasonCode: REASON_CODES.AUDIENCE_MISMATCH,
      };
    }

    // 4. Revocation check
    if (capability.revoked_at) {
      return {
        valid: false,
        error: "Capability has been revoked.",
        reasonCode: REASON_CODES.CAPABILITY_REVOKED,
      };
    }

    // 5. Expiry check
    const expiresAtMs = new Date(capability.expires_at).getTime();
    if (Date.now() > expiresAtMs) {
      return {
        valid: false,
        error: "Capability has expired.",
        reasonCode: REASON_CODES.CAPABILITY_EXPIRED,
      };
    }

    // 6. Max uses check
    if (capability.max_uses !== null && capability.max_uses !== undefined) {
      if (capability.uses >= capability.max_uses) {
        return {
          valid: false,
          error: "Capability maximum usage count exceeded.",
          reasonCode: REASON_CODES.CAPABILITY_MAX_USES_EXCEEDED,
        };
      }
    }

    // 7. Action scope check
    const actionAllowed =
      capability.actions.includes("*") || capability.actions.includes(context.action);
    if (!actionAllowed) {
      return {
        valid: false,
        error: `Action '${context.action}' is outside capability scope.`,
        reasonCode: REASON_CODES.CAPABILITY_SCOPE_MISMATCH,
      };
    }

    // 8. Resource scope check
    if (capability.resource_constraints.prefix) {
      if (!context.resource.startsWith(capability.resource_constraints.prefix)) {
        return {
          valid: false,
          error: `Resource '${context.resource}' does not match capability prefix '${capability.resource_constraints.prefix}'.`,
          reasonCode: REASON_CODES.CAPABILITY_SCOPE_MISMATCH,
        };
      }
    }

    return {
      valid: true,
      capability,
    };
  }

  public async revoke(tenantId: string, capabilityId: string): Promise<boolean> {
    return this.db.capabilities.revoke(tenantId, capabilityId);
  }

  public async recordUse(tenantId: string, capabilityId: string): Promise<boolean> {
    return this.db.capabilities.incrementUses(tenantId, capabilityId);
  }
}
