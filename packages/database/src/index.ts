import pg from "pg";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  Tenant,
  User,
  Agent,
  McpServer,
  McpTool,
  Contract,
  ContractVersion,
  Capability,
  Approval,
  AuthorizationDecision,
  ExecutionRecord,
  AuditEvent,
  REASON_CODES,
  hashAuditEvent,
} from "@boundary/contracts";
import { Config, loadConfig } from "@boundary/config";

export interface DatabaseAdapter {
  isAvailable(): Promise<boolean>;
  applyMigrations(migrationsDir: string): Promise<void>;
  close(): Promise<void>;

  // Repositories
  tenants: {
    create(tenant: Tenant): Promise<Tenant>;
    get(id: string): Promise<Tenant | null>;
  };
  users: {
    ensureDevApprover(tenantId: string, userId: string, email?: string): Promise<User>;
    get(tenantId: string, id: string): Promise<User | null>;
  };
  agents: {
    create(agent: Agent): Promise<Agent>;
    get(tenantId: string, id: string): Promise<Agent | null>;
    getByName(tenantId: string, name: string): Promise<Agent | null>;
    list(tenantId: string): Promise<Agent[]>;
  };
  mcpServers: {
    create(server: McpServer): Promise<McpServer>;
    get(tenantId: string, id: string): Promise<McpServer | null>;
    list(tenantId: string): Promise<McpServer[]>;
  };
  mcpTools: {
    upsert(tool: McpTool): Promise<McpTool>;
    get(tenantId: string, serverId: string, toolName: string): Promise<McpTool | null>;
    list(tenantId: string): Promise<McpTool[]>;
  };
  contracts: {
    create(contract: Contract, version: ContractVersion): Promise<{ contract: Contract; version: ContractVersion }>;
    get(tenantId: string, id: string): Promise<Contract | null>;
    getActiveVersionForAgent(tenantId: string, agentId: string): Promise<ContractVersion | null>;
    list(tenantId: string): Promise<Contract[]>;
    listVersions(tenantId: string, contractId: string): Promise<ContractVersion[]>;
  };
  capabilities: {
    create(cap: Capability): Promise<Capability>;
    getByHash(tokenHash: string): Promise<Capability | null>;
    get(tenantId: string, id: string): Promise<Capability | null>;
    revoke(tenantId: string, id: string): Promise<boolean>;
    incrementUses(tenantId: string, id: string): Promise<boolean>;
    list(tenantId: string): Promise<Capability[]>;
  };
  approvals: {
    create(approval: Approval): Promise<Approval>;
    get(tenantId: string, id: string): Promise<Approval | null>;
    decide(tenantId: string, id: string, status: "approved" | "rejected", approverUserId: string): Promise<Approval | null>;
    consumeAtomic(tenantId: string, id: string, argumentsDigest: string): Promise<{ success: boolean; error?: string }>;
    listPending(tenantId: string): Promise<Approval[]>;
    list(tenantId: string): Promise<Approval[]>;
  };
  decisions: {
    create(decision: AuthorizationDecision): Promise<AuthorizationDecision>;
    get(tenantId: string, id: string): Promise<AuthorizationDecision | null>;
    list(tenantId: string, limit?: number): Promise<AuthorizationDecision[]>;
  };
  executions: {
    create(exec: ExecutionRecord): Promise<ExecutionRecord>;
    updateStatus(tenantId: string, id: string, status: ExecutionRecord["status"], error?: string): Promise<void>;
    list(tenantId: string, limit?: number): Promise<ExecutionRecord[]>;
  };
  audit: {
    append(event: Omit<AuditEvent, "id" | "event_hash" | "previous_hash">): Promise<AuditEvent>;
    list(tenantId: string, limit?: number): Promise<AuditEvent[]>;
  };
}

/**
 * In-memory fallback database providing strictly tenant-scoped operations,
 * atomic transactions, and hash verification when external Postgres container is offline.
 */
export class InMemoryDatabase implements DatabaseAdapter {
  private _tenants = new Map<string, Tenant>();
  private _users = new Map<string, User>();
  private _agents = new Map<string, Agent>();
  private _mcpServers = new Map<string, McpServer>();
  private _mcpTools = new Map<string, McpTool>();
  private _contracts = new Map<string, Contract>();
  private _contractVersions = new Map<string, ContractVersion>();
  private _capabilities = new Map<string, Capability>();
  private _approvals = new Map<string, Approval>();
  private _decisions = new Map<string, AuthorizationDecision>();
  private _executions = new Map<string, ExecutionRecord>();
  private _auditEvents: AuditEvent[] = [];
  private _lastAuditHash: string | null = null;

  async isAvailable(): Promise<boolean> {
    return true;
  }
  async applyMigrations(): Promise<void> {}
  async close(): Promise<void> {}

  tenants = {
    create: async (t: Tenant) => {
      this._tenants.set(t.id, { ...t });
      return t;
    },
    get: async (id: string) => this._tenants.get(id) ?? null,
  };

  users = {
    ensureDevApprover: async (
      tenantId: string,
      userId: string,
      email: string = "approver@authorized-company.com"
    ): Promise<User> => {
      const existing = this._users.get(userId);
      if (existing && existing.tenant_id === tenantId) return existing;
      const user: User = {
        id: userId,
        tenant_id: tenantId,
        external_subject: "dev-approver-1",
        email,
        role: "approver",
        status: "active",
        created_at: new Date().toISOString(),
      };
      this._users.set(userId, user);
      return user;
    },
    get: async (tenantId: string, id: string) => {
      const u = this._users.get(id);
      return u && u.tenant_id === tenantId ? u : null;
    },
  };

  agents = {
    create: async (a: Agent) => {
      this._agents.set(a.id, { ...a });
      return a;
    },
    get: async (tenantId: string, id: string) => {
      const a = this._agents.get(id);
      return a && a.tenant_id === tenantId ? a : null;
    },
    getByName: async (tenantId: string, name: string) => {
      for (const a of this._agents.values()) {
        if (a.tenant_id === tenantId && a.name === name) return a;
      }
      return null;
    },
    list: async (tenantId: string) => {
      return Array.from(this._agents.values()).filter((a) => a.tenant_id === tenantId);
    },
  };

  mcpServers = {
    create: async (s: McpServer) => {
      this._mcpServers.set(s.id, { ...s });
      return s;
    },
    get: async (tenantId: string, id: string) => {
      const s = this._mcpServers.get(id);
      return s && s.tenant_id === tenantId ? s : null;
    },
    list: async (tenantId: string) => {
      return Array.from(this._mcpServers.values()).filter((s) => s.tenant_id === tenantId);
    },
  };

  mcpTools = {
    upsert: async (t: McpTool) => {
      const key = `${t.tenant_id}:${t.server_id}:${t.tool_name}`;
      this._mcpTools.set(key, { ...t });
      return t;
    },
    get: async (tenantId: string, serverId: string, toolName: string) => {
      return this._mcpTools.get(`${tenantId}:${serverId}:${toolName}`) ?? null;
    },
    list: async (tenantId: string) => {
      return Array.from(this._mcpTools.values()).filter((t) => t.tenant_id === tenantId);
    },
  };

  contracts = {
    create: async (contract: Contract, version: ContractVersion) => {
      this._contracts.set(contract.id, { ...contract });
      this._contractVersions.set(version.id, { ...version });
      return { contract, version };
    },
    get: async (tenantId: string, id: string) => {
      const c = this._contracts.get(id);
      return c && c.tenant_id === tenantId ? c : null;
    },
    getActiveVersionForAgent: async (tenantId: string, agentId: string) => {
      // Find published active version for this agent within tenant
      for (const cv of this._contractVersions.values()) {
        if (
          cv.tenant_id === tenantId &&
          cv.document.agent_id === agentId &&
          (cv.status === "published" || cv.status === "validated" || cv.status === "draft")
        ) {
          return cv;
        }
      }
      return null;
    },
    list: async (tenantId: string) => {
      return Array.from(this._contracts.values()).filter((c) => c.tenant_id === tenantId);
    },
    listVersions: async (tenantId: string, contractId: string) => {
      return Array.from(this._contractVersions.values()).filter(
        (v) => v.tenant_id === tenantId && v.contract_id === contractId
      );
    },
  };

  capabilities = {
    create: async (cap: Capability) => {
      this._capabilities.set(cap.id, { ...cap });
      return cap;
    },
    getByHash: async (tokenHash: string) => {
      for (const c of this._capabilities.values()) {
        if (c.token_hash === tokenHash) return c;
      }
      return null;
    },
    get: async (tenantId: string, id: string) => {
      const c = this._capabilities.get(id);
      return c && c.tenant_id === tenantId ? c : null;
    },
    revoke: async (tenantId: string, id: string) => {
      const c = await this.capabilities.get(tenantId, id);
      if (c) {
        c.revoked_at = new Date().toISOString();
        return true;
      }
      return false;
    },
    incrementUses: async (tenantId: string, id: string) => {
      const c = await this.capabilities.get(tenantId, id);
      if (c) {
        c.uses = (c.uses ?? 0) + 1;
        return true;
      }
      return false;
    },
    list: async (tenantId: string) => {
      return Array.from(this._capabilities.values()).filter((c) => c.tenant_id === tenantId);
    },
  };

  approvals = {
    create: async (app: Approval) => {
      this._approvals.set(app.id, { ...app });
      return app;
    },
    get: async (tenantId: string, id: string) => {
      const a = this._approvals.get(id);
      return a && a.tenant_id === tenantId ? a : null;
    },
    decide: async (tenantId: string, id: string, status: "approved" | "rejected", approverUserId: string) => {
      const a = await this.approvals.get(tenantId, id);
      if (!a) return null;
      if (a.status !== "pending") return null;
      a.status = status;
      a.approver_user_id = approverUserId;
      a.decided_at = new Date().toISOString();
      return a;
    },
    consumeAtomic: async (tenantId: string, id: string, argumentsDigest: string) => {
      const a = await this.approvals.get(tenantId, id);
      if (!a) {
        return { success: false, error: REASON_CODES.APPROVAL_NOT_FOUND };
      }
      if (a.status === "consumed") {
        return { success: false, error: REASON_CODES.APPROVAL_REPLAY_DETECTED };
      }
      if (a.status !== "approved") {
        return { success: false, error: REASON_CODES.APPROVAL_NOT_APPROVED };
      }
      if (new Date(a.expires_at).getTime() < Date.now()) {
        a.status = "expired";
        return { success: false, error: REASON_CODES.APPROVAL_EXPIRED };
      }
      if (a.arguments_digest !== argumentsDigest) {
        return { success: false, error: REASON_CODES.ARGUMENTS_DIGEST_MISMATCH };
      }

      // Concurrency-safe atomic consumption
      a.status = "consumed";
      a.consumed_at = new Date().toISOString();
      return { success: true };
    },
    listPending: async (tenantId: string) => {
      return Array.from(this._approvals.values()).filter(
        (a) => a.tenant_id === tenantId && a.status === "pending"
      );
    },
    list: async (tenantId: string) => {
      return Array.from(this._approvals.values()).filter((a) => a.tenant_id === tenantId);
    },
  };

  decisions = {
    create: async (d: AuthorizationDecision) => {
      this._decisions.set(d.id, { ...d });
      return d;
    },
    get: async (tenantId: string, id: string) => {
      const d = this._decisions.get(id);
      return d && d.tenant_id === tenantId ? d : null;
    },
    list: async (tenantId: string, limit: number = 50) => {
      return Array.from(this._decisions.values())
        .filter((d) => d.tenant_id === tenantId)
        .slice(-limit)
        .reverse();
    },
  };

  executions = {
    create: async (e: ExecutionRecord) => {
      this._executions.set(e.id, { ...e });
      return e;
    },
    updateStatus: async (tenantId: string, id: string, status: ExecutionRecord["status"], error?: string) => {
      const e = this._executions.get(id);
      if (e && e.tenant_id === tenantId) {
        e.status = status;
        e.completed_at = new Date().toISOString();
        if (error) e.error_code = error;
      }
    },
    list: async (tenantId: string, limit: number = 50) => {
      return Array.from(this._executions.values())
        .filter((e) => e.tenant_id === tenantId)
        .slice(-limit)
        .reverse();
    },
  };

  audit = {
    append: async (eventData: Omit<AuditEvent, "id" | "event_hash" | "previous_hash">) => {
      const id = String(this._auditEvents.length + 1);
      const createdAt = new Date().toISOString();
      const prevHash = this._lastAuditHash;
      const eventHash = hashAuditEvent(prevHash, eventData.event_data_redacted, createdAt);

      const record: AuditEvent = {
        id,
        tenant_id: eventData.tenant_id,
        event_type: eventData.event_type,
        actor_type: eventData.actor_type,
        actor_id: eventData.actor_id,
        entity_type: eventData.entity_type,
        entity_id: eventData.entity_id,
        correlation_id: eventData.correlation_id,
        event_data_redacted: eventData.event_data_redacted,
        previous_hash: prevHash,
        event_hash: eventHash,
        created_at: createdAt,
      };

      this._auditEvents.push(record);
      this._lastAuditHash = eventHash;
      return record;
    },
    list: async (tenantId: string, limit: number = 50) => {
      return this._auditEvents
        .filter((a) => a.tenant_id === tenantId)
        .slice(-limit)
        .reverse();
    },
  };
}

/**
 * Standard PostgreSQL Database adapter implementation with pool, migrations,
 * parameterized SQL, and tenant isolation constraints.
 */
export class PostgresDatabaseAdapter implements DatabaseAdapter {
  private pool: pg.Pool;

  constructor(databaseUrl: string) {
    this.pool = new pg.Pool({ connectionString: databaseUrl, connectionTimeoutMillis: 2000 });
  }

  async isAvailable(): Promise<boolean> {
    try {
      const res = await this.pool.query("SELECT 1 as ready");
      return res.rowCount === 1;
    } catch {
      return false;
    }
  }

  async applyMigrations(migrationsDir: string): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(77319001)");
      await client.query(`
        CREATE TABLE IF NOT EXISTS _migrations (
          id serial PRIMARY KEY,
          filename text NOT NULL UNIQUE,
          checksum text NOT NULL,
          applied_at timestamptz NOT NULL DEFAULT now()
        );
      `);

      const files = fs.readdirSync(migrationsDir).filter((f) => f.endsWith(".sql")).sort();
      for (const file of files) {
        const filePath = path.join(migrationsDir, file);
        const sql = fs.readFileSync(filePath, "utf8");
        const checksum = crypto.createHash("sha256").update(sql).digest("hex");

        const applied = await client.query("SELECT id FROM _migrations WHERE filename = $1", [file]);
        if (applied.rowCount === 0) {
          await client.query(sql);
          await client.query(
            "INSERT INTO _migrations (filename, checksum) VALUES ($1, $2)",
            [file, checksum]
          );
        }
      }
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  tenants = {
    create: async (t: Tenant): Promise<Tenant> => {
      await this.pool.query(
        "INSERT INTO tenants (id, name, status, created_at) VALUES ($1, $2, $3, $4)",
        [t.id, t.name, t.status, t.created_at]
      );
      return t;
    },
    get: async (id: string): Promise<Tenant | null> => {
      const res = await this.pool.query("SELECT * FROM tenants WHERE id = $1", [id]);
      return (res.rows[0] as Tenant) ?? null;
    },
  };

  users = {
    ensureDevApprover: async (
      tenantId: string,
      userId: string,
      email: string = "approver@authorized-company.com"
    ): Promise<User> => {
      await this.pool.query(
        `INSERT INTO users (id, tenant_id, external_subject, email, role, status)
         VALUES ($1, $2, $3, $4, 'approver', 'active')
         ON CONFLICT (tenant_id, external_subject) DO NOTHING`,
        [userId, tenantId, "dev-approver-1", email]
      );
      const res = await this.pool.query("SELECT * FROM users WHERE tenant_id = $1 AND id = $2", [
        tenantId,
        userId,
      ]);
      if (res.rows[0]) {
        return res.rows[0] as User;
      }
      const fallbackRes = await this.pool.query(
        "SELECT * FROM users WHERE tenant_id = $1 AND external_subject = $2",
        [tenantId, "dev-approver-1"]
      );
      return fallbackRes.rows[0] as User;
    },
    get: async (tenantId: string, id: string): Promise<User | null> => {
      const res = await this.pool.query("SELECT * FROM users WHERE tenant_id = $1 AND id = $2", [
        tenantId,
        id,
      ]);
      return (res.rows[0] as User) ?? null;
    },
  };

  agents = {
    create: async (a: Agent): Promise<Agent> => {
      await this.pool.query(
        "INSERT INTO agents (id, tenant_id, name, runtime_type, credential_hash, status, created_at, updated_at) VALUES ($1, $2, $3, $4, decode($5, 'hex'), $6, $7, $8)",
        [a.id, a.tenant_id, a.name, a.runtime_type, a.credential_hash, a.status, a.created_at, a.updated_at]
      );
      return a;
    },
    get: async (tenantId: string, id: string): Promise<Agent | null> => {
      const res = await this.pool.query(
        "SELECT *, encode(credential_hash, 'hex') as credential_hash FROM agents WHERE tenant_id = $1 AND id = $2",
        [tenantId, id]
      );
      return (res.rows[0] as Agent) ?? null;
    },
    getByName: async (tenantId: string, name: string): Promise<Agent | null> => {
      const res = await this.pool.query(
        "SELECT *, encode(credential_hash, 'hex') as credential_hash FROM agents WHERE tenant_id = $1 AND name = $2",
        [tenantId, name]
      );
      return (res.rows[0] as Agent) ?? null;
    },
    list: async (tenantId: string): Promise<Agent[]> => {
      const res = await this.pool.query(
        "SELECT *, encode(credential_hash, 'hex') as credential_hash FROM agents WHERE tenant_id = $1 ORDER BY created_at ASC",
        [tenantId]
      );
      return res.rows as Agent[];
    },
  };

  mcpServers = {
    create: async (s: McpServer): Promise<McpServer> => {
      await this.pool.query(
        "INSERT INTO mcp_servers (id, tenant_id, name, transport, endpoint, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        [s.id, s.tenant_id, s.name, s.transport, s.endpoint ?? null, s.status, s.created_at, s.updated_at]
      );
      return s;
    },
    get: async (tenantId: string, id: string): Promise<McpServer | null> => {
      const res = await this.pool.query("SELECT * FROM mcp_servers WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rows[0] as McpServer) ?? null;
    },
    list: async (tenantId: string): Promise<McpServer[]> => {
      const res = await this.pool.query("SELECT * FROM mcp_servers WHERE tenant_id = $1", [tenantId]);
      return res.rows as McpServer[];
    },
  };

  mcpTools = {
    upsert: async (t: McpTool): Promise<McpTool> => {
      const res = await this.pool.query(
        `INSERT INTO mcp_tools (id, tenant_id, server_id, tool_name, schema_json, schema_hash, action_key, resource_mapping_key, enabled, discovered_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (server_id, tool_name) DO UPDATE SET
           schema_json = EXCLUDED.schema_json,
           schema_hash = EXCLUDED.schema_hash,
           discovered_at = EXCLUDED.discovered_at
         RETURNING *`,
        [t.id, t.tenant_id, t.server_id, t.tool_name, JSON.stringify(t.schema_json), t.schema_hash, t.action_key, t.resource_mapping_key, t.enabled, t.discovered_at]
      );
      return (res.rows[0] as McpTool) ?? t;
    },
    get: async (tenantId: string, serverId: string, toolName: string): Promise<McpTool | null> => {
      const res = await this.pool.query(
        "SELECT * FROM mcp_tools WHERE tenant_id = $1 AND server_id = $2 AND tool_name = $3",
        [tenantId, serverId, toolName]
      );
      return (res.rows[0] as McpTool) ?? null;
    },
    list: async (tenantId: string): Promise<McpTool[]> => {
      const res = await this.pool.query("SELECT * FROM mcp_tools WHERE tenant_id = $1", [tenantId]);
      return res.rows as McpTool[];
    },
  };

  contracts = {
    create: async (contract: Contract, version: ContractVersion) => {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        await client.query(
          "INSERT INTO contracts (id, tenant_id, name, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)",
          [contract.id, contract.tenant_id, contract.name, contract.status, contract.created_at, contract.updated_at]
        );
        await client.query(
          `INSERT INTO contract_versions (id, tenant_id, contract_id, version, schema_version, document, document_hash, status, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [version.id, version.tenant_id, version.contract_id, version.version, version.schema_version, JSON.stringify(version.document), version.document_hash, version.status, version.created_at]
        );
        await client.query("COMMIT");
        return { contract, version };
      } catch (e) {
        await client.query("ROLLBACK");
        throw e;
      } finally {
        client.release();
      }
    },
    get: async (tenantId: string, id: string): Promise<Contract | null> => {
      const res = await this.pool.query("SELECT * FROM contracts WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rows[0] as Contract) ?? null;
    },
    getActiveVersionForAgent: async (tenantId: string, agentId: string): Promise<ContractVersion | null> => {
      const res = await this.pool.query(
        `SELECT * FROM contract_versions WHERE tenant_id = $1 AND (document->>'agent_id') = $2 ORDER BY version DESC LIMIT 1`,
        [tenantId, agentId]
      );
      return (res.rows[0] as ContractVersion) ?? null;
    },
    list: async (tenantId: string): Promise<Contract[]> => {
      const res = await this.pool.query("SELECT * FROM contracts WHERE tenant_id = $1", [tenantId]);
      return res.rows as Contract[];
    },
    listVersions: async (tenantId: string, contractId: string): Promise<ContractVersion[]> => {
      const res = await this.pool.query(
        "SELECT * FROM contract_versions WHERE tenant_id = $1 AND contract_id = $2 ORDER BY version DESC",
        [tenantId, contractId]
      );
      return res.rows as ContractVersion[];
    },
  };

  capabilities = {
    create: async (cap: Capability): Promise<Capability> => {
      await this.pool.query(
        `INSERT INTO capabilities (id, tenant_id, token_hash, issuer_type, issuer_id, subject_agent_id, audience, actions, resource_constraints, contract_version_id, expires_at, created_at)
         VALUES ($1, $2, decode($3, 'hex'), $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [cap.id, cap.tenant_id, cap.token_hash, cap.issuer_type, cap.issuer_id, cap.subject_agent_id, cap.audience, cap.actions, JSON.stringify(cap.resource_constraints), cap.contract_version_id, cap.expires_at, cap.created_at]
      );
      return cap;
    },
    getByHash: async (tokenHash: string): Promise<Capability | null> => {
      const res = await this.pool.query("SELECT *, encode(token_hash, 'hex') as token_hash FROM capabilities WHERE token_hash = decode($1, 'hex')", [tokenHash]);
      return (res.rows[0] as Capability) ?? null;
    },
    get: async (tenantId: string, id: string): Promise<Capability | null> => {
      const res = await this.pool.query("SELECT *, encode(token_hash, 'hex') as token_hash FROM capabilities WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rows[0] as Capability) ?? null;
    },
    revoke: async (tenantId: string, id: string): Promise<boolean> => {
      const res = await this.pool.query("UPDATE capabilities SET revoked_at = now() WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rowCount ?? 0) > 0;
    },
    incrementUses: async (tenantId: string, id: string): Promise<boolean> => {
      const res = await this.pool.query("UPDATE capabilities SET uses = uses + 1 WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rowCount ?? 0) > 0;
    },
    list: async (tenantId: string): Promise<Capability[]> => {
      const res = await this.pool.query("SELECT *, encode(token_hash, 'hex') as token_hash FROM capabilities WHERE tenant_id = $1 ORDER BY created_at DESC", [tenantId]);
      return res.rows as Capability[];
    },
  };

  approvals = {
    create: async (app: Approval): Promise<Approval> => {
      await this.pool.query(
        `INSERT INTO approvals (id, tenant_id, requesting_agent_id, action_key, resource_ref, arguments_digest, policy_version_id, status, expires_at, idempotency_key, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [app.id, app.tenant_id, app.requesting_agent_id, app.action_key, app.resource_ref, app.arguments_digest, app.policy_version_id, app.status, app.expires_at, app.idempotency_key, app.created_at]
      );
      return app;
    },
    get: async (tenantId: string, id: string): Promise<Approval | null> => {
      const res = await this.pool.query("SELECT * FROM approvals WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rows[0] as Approval) ?? null;
    },
    decide: async (tenantId: string, id: string, status: "approved" | "rejected", approverUserId: string): Promise<Approval | null> => {
      const res = await this.pool.query(
        `UPDATE approvals SET status = $1, approver_user_id = $2, decided_at = now()
         WHERE tenant_id = $3 AND id = $4 AND status = 'pending' RETURNING *`,
        [status, approverUserId, tenantId, id]
      );
      return (res.rows[0] as Approval) ?? null;
    },
    consumeAtomic: async (tenantId: string, id: string, argumentsDigest: string) => {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        const res = await client.query(
          "SELECT * FROM approvals WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
          [tenantId, id]
        );
        const a = res.rows[0] as Approval | undefined;
        if (!a) {
          await client.query("ROLLBACK");
          return { success: false, error: REASON_CODES.APPROVAL_NOT_FOUND };
        }
        if (a.status === "consumed") {
          await client.query("ROLLBACK");
          return { success: false, error: REASON_CODES.APPROVAL_REPLAY_DETECTED };
        }
        if (a.status !== "approved") {
          await client.query("ROLLBACK");
          return { success: false, error: REASON_CODES.APPROVAL_NOT_APPROVED };
        }
        if (new Date(a.expires_at).getTime() < Date.now()) {
          await client.query("UPDATE approvals SET status = 'expired' WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
          await client.query("COMMIT");
          return { success: false, error: REASON_CODES.APPROVAL_EXPIRED };
        }
        if (a.arguments_digest !== argumentsDigest) {
          await client.query("ROLLBACK");
          return { success: false, error: REASON_CODES.ARGUMENTS_DIGEST_MISMATCH };
        }

        await client.query(
          "UPDATE approvals SET status = 'consumed', consumed_at = now() WHERE tenant_id = $1 AND id = $2",
          [tenantId, id]
        );
        await client.query("COMMIT");
        return { success: true };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },
    listPending: async (tenantId: string): Promise<Approval[]> => {
      const res = await this.pool.query(
        "SELECT * FROM approvals WHERE tenant_id = $1 AND status = 'pending' ORDER BY created_at DESC",
        [tenantId]
      );
      return res.rows as Approval[];
    },
    list: async (tenantId: string): Promise<Approval[]> => {
      const res = await this.pool.query("SELECT * FROM approvals WHERE tenant_id = $1 ORDER BY created_at DESC", [tenantId]);
      return res.rows as Approval[];
    },
  };

  decisions = {
    create: async (d: AuthorizationDecision): Promise<AuthorizationDecision> => {
      await this.pool.query(
        `INSERT INTO authorization_decisions (id, tenant_id, correlation_id, agent_id, tool_id, action_key, resource_ref, decision, reason_codes, contract_version_id, capability_id, input_digest, pdp_latency_ms, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [d.id, d.tenant_id, d.correlation_id, d.agent_id, d.tool_id, d.action_key, d.resource_ref, d.decision, d.reason_codes, d.contract_version_id ?? null, d.capability_id ?? null, d.input_digest, d.pdp_latency_ms ?? 0, d.evaluated_at]
      );
      return d;
    },
    get: async (tenantId: string, id: string): Promise<AuthorizationDecision | null> => {
      const res = await this.pool.query("SELECT * FROM authorization_decisions WHERE tenant_id = $1 AND id = $2", [tenantId, id]);
      return (res.rows[0] as AuthorizationDecision) ?? null;
    },
    list: async (tenantId: string, limit: number = 50): Promise<AuthorizationDecision[]> => {
      const res = await this.pool.query(
        "SELECT * FROM authorization_decisions WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
        [tenantId, limit]
      );
      return res.rows as AuthorizationDecision[];
    },
  };

  executions = {
    create: async (e: ExecutionRecord): Promise<ExecutionRecord> => {
      await this.pool.query(
        `INSERT INTO executions (id, tenant_id, decision_id, approval_id, idempotency_key, status, downstream_request_id, result_digest, error_code, started_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [e.id, e.tenant_id, e.decision_id, e.approval_id ?? null, e.idempotency_key, e.status, e.downstream_request_id ?? null, e.result_digest ?? null, e.error_code ?? null, e.started_at]
      );
      return e;
    },
    updateStatus: async (tenantId: string, id: string, status: ExecutionRecord["status"], error?: string): Promise<void> => {
      await this.pool.query(
        "UPDATE executions SET status = $1, error_code = $2, completed_at = now() WHERE tenant_id = $3 AND id = $4",
        [status, error ?? null, tenantId, id]
      );
    },
    list: async (tenantId: string, limit: number = 50): Promise<ExecutionRecord[]> => {
      const res = await this.pool.query(
        "SELECT * FROM executions WHERE tenant_id = $1 ORDER BY started_at DESC LIMIT $2",
        [tenantId, limit]
      );
      return res.rows as ExecutionRecord[];
    },
  };

  audit = {
    append: async (eventData: Omit<AuditEvent, "id" | "event_hash" | "previous_hash">): Promise<AuditEvent> => {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        const prevRes = await client.query(
          "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1 FOR UPDATE"
        );
        const prevHash: string | null = prevRes.rows[0]?.event_hash ?? null;
        const createdAt = new Date().toISOString();
        const eventHash = hashAuditEvent(prevHash, eventData.event_data_redacted, createdAt);

        const insertRes = await client.query(
          `INSERT INTO audit_events (tenant_id, event_type, actor_type, actor_id, entity_type, entity_id, correlation_id, event_data_redacted, previous_hash, event_hash, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
          [eventData.tenant_id, eventData.event_type, eventData.actor_type, eventData.actor_id, eventData.entity_type, eventData.entity_id, eventData.correlation_id ?? null, JSON.stringify(eventData.event_data_redacted), prevHash, eventHash, createdAt]
        );
        await client.query("COMMIT");

        return {
          id: String(insertRes.rows[0].id),
          tenant_id: eventData.tenant_id,
          event_type: eventData.event_type,
          actor_type: eventData.actor_type,
          actor_id: eventData.actor_id,
          entity_type: eventData.entity_type,
          entity_id: eventData.entity_id,
          correlation_id: eventData.correlation_id,
          event_data_redacted: eventData.event_data_redacted,
          previous_hash: prevHash,
          event_hash: eventHash,
          created_at: createdAt,
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },
    list: async (tenantId: string, limit: number = 50): Promise<AuditEvent[]> => {
      const res = await this.pool.query(
        "SELECT * FROM audit_events WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2",
        [tenantId, limit]
      );
      return res.rows as AuditEvent[];
    },
  };
}

/**
 * Creates and initializes the active database adapter.
 * Tries Postgres first; if Postgres is unreachable, falls back to the in-memory adapter.
 */
export async function getDatabase(databaseUrl?: string): Promise<DatabaseAdapter> {
  const url = databaseUrl ?? loadConfig().DATABASE_URL;
  if (url) {
    try {
      const pgAdapter = new PostgresDatabaseAdapter(url);
      const ready = await pgAdapter.isAvailable();
      if (ready) {
        return pgAdapter;
      }
    } catch {
      // Postgres not running locally; fallback to in-memory
    }
  }
  return new InMemoryDatabase();
}

export const defaultDatabase = new InMemoryDatabase();
