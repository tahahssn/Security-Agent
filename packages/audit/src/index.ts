import { AuditEvent } from "@boundary/contracts";
import { DatabaseAdapter } from "@boundary/database";

const SENSITIVE_KEYS = new Set([
  "authorization",
  "bearer",
  "token",
  "raw_token",
  "secret",
  "password",
  "api_key",
  "apikey",
  "pepper",
  "credentials",
  "credential",
  "private_key",
]);

/**
 * Deeply redacts sensitive keys and values from records before audit persistence.
 */
export function redactSensitiveData(data: unknown): unknown {
  if (data === null || typeof data !== "object") {
    if (typeof data === "string") {
      // Redact potential Bearer tokens or cap_ tokens in strings
      if (data.startsWith("Bearer ") || data.startsWith("cap_") || data.startsWith("sk_")) {
        return "[REDACTED_SECRET]";
      }
    }
    return data;
  }

  if (Array.isArray(data)) {
    return data.map(redactSensitiveData);
  }

  const result: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(data as Record<string, unknown>)) {
    const lowerKey = key.toLowerCase();
    if (SENSITIVE_KEYS.has(lowerKey) || lowerKey.includes("secret") || lowerKey.includes("password") || lowerKey.includes("token")) {
      result[key] = "[REDACTED]";
    } else {
      result[key] = redactSensitiveData(val);
    }
  }
  return result;
}

export interface RecordAuditEventParams {
  tenantId: string;
  eventType: string;
  actorType: "agent" | "user" | "system";
  actorId: string;
  entityType: string;
  entityId: string;
  correlationId?: string;
  eventData: Record<string, unknown>;
}

export class AuditService {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  public async recordEvent(params: RecordAuditEventParams): Promise<AuditEvent> {
    const redactedData = redactSensitiveData(params.eventData) as Record<string, unknown>;

    return this.db.audit.append({
      tenant_id: params.tenantId,
      event_type: params.eventType,
      actor_type: params.actorType,
      actor_id: params.actorId,
      entity_type: params.entityType,
      entity_id: params.entityId,
      correlation_id: params.correlationId ?? null,
      event_data_redacted: redactedData,
      created_at: new Date().toISOString(),
    });
  }

  public async listEvents(tenantId: string, limit: number = 50): Promise<AuditEvent[]> {
    return this.db.audit.list(tenantId, limit);
  }
}
