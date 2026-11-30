import crypto from "node:crypto";
import {
  Approval,
  ApprovalSchema,
  ApprovalStatus,
  hashArguments,
  REASON_CODES,
} from "@boundary/contracts";
import { DatabaseAdapter } from "@boundary/database";

export interface CreateApprovalParams {
  tenantId: string;
  agentId: string;
  actionKey: string;
  resourceRef: string;
  arguments: Record<string, unknown>;
  policyVersionId: string;
  expiresInSeconds?: number;
  idempotencyKey?: string;
}

export class ApprovalService {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  /**
   * Creates a pending human approval request with a deterministic arguments digest.
   */
  public async createRequest(params: CreateApprovalParams): Promise<Approval> {
    const argsDigest = hashArguments(params.arguments);
    const now = new Date();
    const expiresIn = params.expiresInSeconds ?? 1800; // 30 minutes default
    const expiresAt = new Date(now.getTime() + expiresIn * 1000).toISOString();
    const idempotencyKey =
      params.idempotencyKey ??
      `app_${params.agentId}_${params.actionKey}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;

    const approval: Approval = {
      id: crypto.randomUUID(),
      tenant_id: params.tenantId,
      requesting_agent_id: params.agentId,
      approver_user_id: null,
      action_key: params.actionKey,
      resource_ref: params.resourceRef,
      arguments_digest: argsDigest,
      policy_version_id: params.policyVersionId,
      status: "pending",
      expires_at: expiresAt,
      decided_at: null,
      consumed_at: null,
      idempotency_key: idempotencyKey,
      created_at: now.toISOString(),
    };

    return this.db.approvals.create(approval);
  }

  public async get(tenantId: string, id: string): Promise<Approval | null> {
    return this.db.approvals.get(tenantId, id);
  }

  public async listPending(tenantId: string): Promise<Approval[]> {
    return this.db.approvals.listPending(tenantId);
  }

  public async listAll(tenantId: string): Promise<Approval[]> {
    return this.db.approvals.list(tenantId);
  }

  public async decide(
    tenantId: string,
    id: string,
    decision: "approved" | "rejected",
    approverUserId: string
  ): Promise<Approval | null> {
    return this.db.approvals.decide(tenantId, id, decision, approverUserId);
  }

  /**
   * Concurrency-safe atomic consumption.
   * Verifies that arguments have not been altered, approval is in approved state,
   * not expired, and not previously consumed.
   */
  public async consumeAtomic(
    tenantId: string,
    id: string,
    currentArguments: Record<string, unknown>
  ): Promise<{ success: boolean; error?: string }> {
    const currentDigest = hashArguments(currentArguments);
    return this.db.approvals.consumeAtomic(tenantId, id, currentDigest);
  }
}
