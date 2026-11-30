import crypto from "node:crypto";
import {
  ExecutionRecord,
  sha256Hex,
  canonicalJsonStringify,
} from "@boundary/contracts";
import { DatabaseAdapter } from "@boundary/database";
import { DownstreamConnector } from "@boundary/connectors";
import { AuditService } from "@boundary/audit";

export interface ExecuteSideEffectParams {
  tenantId: string;
  decisionId: string;
  approvalId?: string | null;
  toolName: string;
  arguments: Record<string, unknown>;
  connector: DownstreamConnector;
  correlationId: string;
  idempotencyKey?: string;
  auditService?: AuditService;
}

export interface ExecutionResult {
  executionRecord: ExecutionRecord;
  downstreamResult: { content: Array<{ type: string; text: string }>; isError?: boolean };
}

export class ExecutionService {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  public async execute(params: ExecuteSideEffectParams): Promise<ExecutionResult> {
    const idempotencyKey =
      params.idempotencyKey ??
      `exec_${params.tenantId}_${params.toolName}_${params.correlationId}_${crypto.randomBytes(4).toString("hex")}`;

    const executionRecord: ExecutionRecord = {
      id: crypto.randomUUID(),
      tenant_id: params.tenantId,
      decision_id: params.decisionId,
      approval_id: params.approvalId ?? null,
      idempotency_key: idempotencyKey,
      status: "started",
      downstream_request_id: null,
      result_digest: null,
      error_code: null,
      started_at: new Date().toISOString(),
      completed_at: null,
    };

    // Persist started state before side effect
    await this.db.executions.create(executionRecord);

    let downstreamResult: { content: Array<{ type: string; text: string }>; isError?: boolean };

    try {
      downstreamResult = await params.connector.executeTool(params.toolName, params.arguments);

      const resultDigest = sha256Hex(canonicalJsonStringify(downstreamResult));
      const status = downstreamResult.isError ? "failed" : "succeeded";

      await this.db.executions.updateStatus(
        params.tenantId,
        executionRecord.id,
        status,
        downstreamResult.isError ? "DOWNSTREAM_TOOL_ERROR" : undefined
      );

      executionRecord.status = status;
      executionRecord.result_digest = resultDigest;
      executionRecord.completed_at = new Date().toISOString();

      if (params.auditService) {
        await params.auditService.recordEvent({
          tenantId: params.tenantId,
          eventType: "EXECUTION_COMPLETED",
          actorType: "system",
          actorId: "boundary-gateway",
          entityType: "execution",
          entityId: executionRecord.id,
          correlationId: params.correlationId,
          eventData: {
            tool_name: params.toolName,
            status,
            result_digest: resultDigest,
          },
        });
      }

      return {
        executionRecord,
        downstreamResult,
      };
    } catch (err: any) {
      const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
      const status = isTimeout ? "unknown" : "failed";

      await this.db.executions.updateStatus(
        params.tenantId,
        executionRecord.id,
        status,
        err.message
      );

      executionRecord.status = status;
      executionRecord.error_code = err.message;
      executionRecord.completed_at = new Date().toISOString();

      if (params.auditService) {
        await params.auditService.recordEvent({
          tenantId: params.tenantId,
          eventType: "EXECUTION_FAILED",
          actorType: "system",
          actorId: "boundary-gateway",
          entityType: "execution",
          entityId: executionRecord.id,
          correlationId: params.correlationId,
          eventData: {
            tool_name: params.toolName,
            status,
            error: err.message,
          },
        });
      }

      return {
        executionRecord,
        downstreamResult: {
          isError: true,
          content: [{ type: "text", text: `Downstream execution failure: ${err.message}` }],
        },
      };
    }
  }
}
