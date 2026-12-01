import http from "node:http";
import crypto from "node:crypto";
import path from "node:path";
import { URL, fileURLToPath, pathToFileURL } from "node:url";
import {
  REASON_CODES,
  hashContractDocument,
  AgentSchema,
  McpServerSchema,
  ContractSchema,
} from "@boundary/contracts";
import { Config, loadConfig } from "@boundary/config";
import { DatabaseAdapter, defaultDatabase, getDatabase } from "@boundary/database";
import { IdentityProvider, defaultIdentityProvider } from "@boundary/identity";
import { BoundaryGateway, handleMcpHttpRequest } from "../../gateway/src/index.js";
import { demoMcpServer } from "../../demo-mcp-server/src/index.js";
import { PolicyEngine, OpaClient } from "@boundary/policy";
import { CapabilityService } from "@boundary/capabilities";
import { ApprovalService } from "@boundary/approvals";
import { AuditService } from "@boundary/audit";

export class ControlApiServer {
  private readonly config: Config;
  private readonly db: DatabaseAdapter;
  private readonly identityProvider: IdentityProvider;
  private readonly gateway: BoundaryGateway;
  private readonly capabilityService: CapabilityService;
  private readonly approvalService: ApprovalService;
  private readonly auditService: AuditService;
  private readonly policyEngine: PolicyEngine;
  private server?: http.Server;

  constructor(options: {
    config?: Config;
    db?: DatabaseAdapter;
    identityProvider?: IdentityProvider;
    gateway?: BoundaryGateway;
  } = {}) {
    this.config = options.config ?? loadConfig();
    this.db = options.db ?? defaultDatabase;
    this.identityProvider = options.identityProvider ?? defaultIdentityProvider;
    this.gateway = options.gateway ?? new BoundaryGateway({
      config: this.config,
      db: this.db,
      identityProvider: this.identityProvider,
    });
    this.capabilityService = new CapabilityService(this.db, this.config);
    this.approvalService = new ApprovalService(this.db);
    this.auditService = new AuditService(this.db);
    this.policyEngine = new PolicyEngine();
  }

  /**
   * Dispatches a synthetic in-process HTTP request directly through the handler
   * without requiring an open TCP port or network socket.
   */
  public async inject(options: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: any;
  }): Promise<{ status: number; headers: Record<string, string>; body: any; text: string }> {
    const { EventEmitter } = await import("node:events");
    const { Readable } = await import("node:stream");

    const bodyBuf =
      options.body !== undefined
        ? Buffer.isBuffer(options.body)
          ? options.body
          : Buffer.from(
              typeof options.body === "string" ? options.body : JSON.stringify(options.body),
              "utf8"
            )
        : Buffer.alloc(0);

    const req: any = new Readable({
      read() {
        if (bodyBuf.length > 0) {
          this.push(bodyBuf);
        }
        this.push(null);
      },
    });

    const normalizedHeaders: Record<string, string> = {
      host: "127.0.0.1",
    };
    for (const [k, v] of Object.entries(options.headers ?? {})) {
      normalizedHeaders[k.toLowerCase()] = v;
    }

    req.method = options.method.toUpperCase();
    req.url = options.url;
    req.headers = normalizedHeaders;
    if (req.url.startsWith("/mcp")) {
      const fullUrl = `http://127.0.0.1${req.url}`;
      const method = req.method;
      req._webRequest = new Request(fullUrl, {
        method,
        headers: normalizedHeaders,
        body: method === "GET" || method === "HEAD" ? undefined : bodyBuf,
      });
    }

    let statusCode = 200;
    const responseHeaders: Record<string, string> = {};
    const chunks: Buffer[] = [];
    let resolved = false;

    return new Promise((resolve) => {
      const res: any = new EventEmitter();
      res.statusCode = 200;
      res.headersSent = false;
      res.writableEnded = false;
      res.setHeader = (name: string, value: string | string[]) => {
        responseHeaders[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : String(value);
      };
      res.getHeader = (name: string) => responseHeaders[name.toLowerCase()];
      res.removeHeader = (name: string) => {
        delete responseHeaders[name.toLowerCase()];
      };
      res.writeHead = (status: number, arg2?: any, arg3?: any) => {
        statusCode = status;
        res.statusCode = status;
        const headers = typeof arg2 === "object" && arg2 !== null ? arg2 : arg3;
        if (headers && typeof headers === "object") {
          for (const [k, v] of Object.entries(headers)) {
            responseHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
          }
        }
        res.headersSent = true;
        return res;
      };
      res.flushHeaders = () => {
        res.headersSent = true;
      };
      res.write = (chunk: any) => {
        if (chunk !== undefined && chunk !== null) {
          chunks.push(
            chunk instanceof Uint8Array ? Buffer.from(chunk) : Buffer.from(String(chunk), "utf8")
          );
        }
        return true;
      };
      res.end = (chunk?: any) => {
        if (resolved) return res;
        resolved = true;
        if (chunk !== undefined && chunk !== null) {
          chunks.push(
            chunk instanceof Uint8Array ? Buffer.from(chunk) : Buffer.from(String(chunk), "utf8")
          );
        }
        res.writableEnded = true;
        const responseBody = Buffer.concat(chunks).toString("utf8");
        let parsed: any = responseBody;
        try {
          parsed = JSON.parse(responseBody);
        } catch {}
        res.emit("finish");
        res.emit("close");
        resolve({
          status: statusCode || res.statusCode,
          headers: responseHeaders,
          body: parsed,
          text: responseBody,
        });
        return res;
      };

      this.handleRequest(req, res).catch((err) => {
        if (!resolved) {
          resolved = true;
          resolve({
            status: 500,
            headers: responseHeaders,
            body: { error: err.message },
            text: err.message,
          });
        }
      });
    });
  }

  public getHttpServer(): http.Server {
    if (!this.server) {
      this.server = http.createServer((req, res) => this.handleRequest(req, res));
    }
    return this.server;
  }

  public async start(port?: number, host?: string): Promise<number> {
    const listenPort = port ?? this.config.CONTROL_API_PORT;
    const listenHost = host ?? this.config.BOUNDARY_HOST;
    const server = this.getHttpServer();
    return new Promise((resolve, reject) => {
      server.listen(listenPort, listenHost, () => {
        const addr = server.address() as { port: number };
        resolve(addr.port);
      });
      server.on("error", reject);
    });
  }

  public async stop(): Promise<void> {
    if (this.server) {
      await new Promise<void>((resolve, reject) => {
        this.server!.close((err) => (err ? reject(err) : resolve()));
      });
      this.server = undefined;
    }
  }

  private async parseJsonBody(req: http.IncomingMessage): Promise<any> {
    return new Promise((resolve, reject) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk;
        if (body.length > 1e6) {
          req.destroy();
          reject(new Error("Payload too large"));
        }
      });
      req.on("end", () => {
        if (!body.trim()) return resolve({});
        try {
          resolve(JSON.parse(body));
        } catch (e) {
          reject(new Error("Malformed JSON body"));
        }
      });
      req.on("error", reject);
    });
  }

  private resolveCorsOrigin(req?: http.IncomingMessage): string {
    const reqOrigin = req?.headers.origin;
    const allowedOrigins = new Set([
      `http://127.0.0.1:${this.config.CONTROL_API_PORT}`,
      `http://localhost:${this.config.CONTROL_API_PORT}`,
      `http://127.0.0.1:${this.config.DASHBOARD_PORT}`,
      `http://localhost:${this.config.DASHBOARD_PORT}`,
    ]);
    if (reqOrigin && allowedOrigins.has(reqOrigin)) {
      return reqOrigin;
    }
    return `http://127.0.0.1:${this.config.CONTROL_API_PORT}`;
  }

  private sendJson(
    res: http.ServerResponse,
    status: number,
    data: unknown,
    req?: http.IncomingMessage
  ): void {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": this.resolveCorsOrigin(req),
      "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Correlation-ID",
    });
    res.end(JSON.stringify(data));
  }

  private sendHtml(res: http.ServerResponse, html: string): void {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
    });
    res.end(html);
  }

  public async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": this.resolveCorsOrigin(req),
        "Access-Control-Allow-Methods": "GET, POST, PATCH, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Correlation-ID",
      });
      res.end();
      return;
    }

    const host = req.headers.host || "127.0.0.1";
    const parsedUrl = new URL(req.url ?? "/", `http://${host}`);
    const pathname = parsedUrl.pathname;
    const authHeader = req.headers.authorization;

    try {
      // 0. Standard MCP Streamable HTTP endpoint (authenticated per-request)
      if (pathname === "/mcp") {
        await handleMcpHttpRequest(req, res, this.gateway, this.identityProvider);
        return;
      }
      // 1. Health checks
      if (pathname === "/health/live" && req.method === "GET") {
        this.sendJson(res, 200, { status: "live", timestamp: new Date().toISOString() });
        return;
      }

      if (pathname === "/health/ready" && req.method === "GET") {
        const dbReady = await this.db.isAvailable();
        let opaReachable = false;
        try {
          const opaResp = await fetch(`${this.config.OPA_URL.replace(/\/+$/, "")}/health`, {
            signal: AbortSignal.timeout(800),
          });
          opaReachable = opaResp.ok;
        } catch {
          opaReachable = false;
        }
        const policyReady = this.config.FAIL_CLOSED_ON_OPA ? opaReachable : true;
        const overallReady = dbReady && policyReady;
        this.sendJson(res, overallReady ? 200 : 503, {
          status: overallReady ? "ready" : "degraded",
          database: dbReady ? "connected" : "unavailable",
          policy_engine: policyReady ? "ready" : "unavailable",
          policy_mode: opaReachable
            ? "opa_connected"
            : this.config.FAIL_CLOSED_ON_OPA
            ? "opa_unavailable"
            : "embedded_deterministic",
          opa_reachable: opaReachable,
          prefer_opa: this.config.PREFER_OPA,
          mcp_endpoint: "/mcp",
          timestamp: new Date().toISOString(),
        });
        return;
      }

      // 2. Dashboard UI
      if (pathname === "/" || pathname === "/dashboard") {
        this.sendHtml(res, this.renderDashboardHtml());
        return;
      }

      // Authenticate all control plane /v1 routes
      const auth = this.identityProvider.authenticate(authHeader ?? this.config.BOUNDARY_DEV_API_KEY);
      if (!auth.authenticated || !auth.principal) {
        this.sendJson(res, 401, {
          error: {
            code: REASON_CODES.UNAUTHENTICATED,
            message: auth.error ?? "Authentication required",
          },
        });
        return;
      }

      const tenantId = auth.principal.tenant_id;

      // 3. Gateway Tool Call & Discovery
      if (pathname === "/v1/gateway/tools" && req.method === "GET") {
        const tools = await this.gateway.listTools(authHeader ?? this.config.BOUNDARY_DEV_API_KEY);
        this.sendJson(res, 200, tools);
        return;
      }

      if (pathname === "/v1/gateway/call" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        const result = await this.gateway.handleToolCall({
          toolName: body.toolName,
          arguments: body.arguments,
          authHeaderOrKey: authHeader ?? this.config.BOUNDARY_DEV_API_KEY,
          capabilityToken: body.capabilityToken,
          approvalId: body.approvalId,
          correlationId: body.correlationId,
        });
        this.sendJson(res, result.isError ? 403 : 200, result);
        return;
      }

      // 4. Agents
      if (pathname === "/v1/agents" && req.method === "GET") {
        const agents = await this.db.agents.list(tenantId);
        this.sendJson(res, 200, { agents });
        return;
      }

      if (pathname === "/v1/agents" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        const agent = await this.db.agents.create({
          id: crypto.randomUUID(),
          tenant_id: tenantId,
          name: body.name,
          runtime_type: body.runtime_type ?? "typescript",
          credential_hash: crypto.createHash("sha256").update(body.credential ?? "secret").digest("hex"),
          status: "active",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        });
        this.sendJson(res, 201, { agent });
        return;
      }

      // 5. MCP Servers
      if (pathname === "/v1/mcp-servers" && req.method === "GET") {
        const servers = await this.db.mcpServers.list(tenantId);
        this.sendJson(res, 200, { servers });
        return;
      }

      if (pathname === "/v1/mcp-servers" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        const server = await this.db.mcpServers.create({
          id: crypto.randomUUID(),
          tenant_id: tenantId,
          name: body.name,
          transport: body.transport ?? "stdio",
          status: "active",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        });
        this.sendJson(res, 201, { server });
        return;
      }

      // 6. Contracts
      if (pathname === "/v1/contracts" && req.method === "GET") {
        const contracts = await this.db.contracts.list(tenantId);
        this.sendJson(res, 200, { contracts });
        return;
      }

      if (pathname === "/v1/contracts" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        const contractId = crypto.randomUUID();
        const now = new Date().toISOString();

        const contractDoc = {
          contract_id: contractId,
          tenant_id: tenantId,
          agent_id: body.agent_id,
          version: 1,
          rules: body.rules ?? [],
          expires_at: body.expires_at ?? null,
        };

        const result = await this.db.contracts.create(
          {
            id: contractId,
            tenant_id: tenantId,
            name: body.name,
            status: "active",
            created_by: null,
            created_at: now,
            updated_at: now,
          },
          {
            id: crypto.randomUUID(),
            tenant_id: tenantId,
            contract_id: contractId,
            version: 1,
            schema_version: 1,
            document: contractDoc,
            document_hash: hashContractDocument(contractDoc),
            status: "published",
            created_at: now,
          }
        );
        this.sendJson(res, 201, result);
        return;
      }

      // 7. Capabilities
      if (pathname === "/v1/capabilities" && req.method === "GET") {
        const capabilities = await this.db.capabilities.list(tenantId);
        this.sendJson(res, 200, { capabilities });
        return;
      }

      if (pathname === "/v1/capabilities" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        let contractVersionId = body.contract_version_id;
        if (!contractVersionId && body.agent_id) {
          const activeVer = await this.db.contracts.getActiveVersionForAgent(
            tenantId,
            body.agent_id
          );
          contractVersionId = activeVer?.id;
        }
        const issued = await this.capabilityService.issue({
          tenantId,
          agentId: body.agent_id,
          issuerType: "user",
          issuerId: auth.principal.id,
          audience: "boundary-gateway",
          actions: body.actions ?? ["*"],
          resourceConstraints: body.resource_constraints ?? {},
          contractVersionId,
          expiresInSeconds: body.expires_in_seconds,
          maxUses: body.max_uses,
        });
        this.sendJson(res, 201, issued);
        return;
      }

      if (pathname.startsWith("/v1/capabilities/") && pathname.endsWith("/revoke") && req.method === "POST") {
        const capId = pathname.split("/")[3] || "";
        const revoked = await this.capabilityService.revoke(tenantId, capId);
        this.sendJson(res, 200, { success: revoked });
        return;
      }

      // 8. Approvals
      if (pathname === "/v1/approvals" && req.method === "GET") {
        const statusFilter = parsedUrl.searchParams.get("status");
        const approvals = statusFilter === "pending"
          ? await this.approvalService.listPending(tenantId)
          : await this.approvalService.listAll(tenantId);
        this.sendJson(res, 200, { approvals });
        return;
      }

      if (pathname.startsWith("/v1/approvals/") && pathname.endsWith("/decision") && req.method === "POST") {
        const approvalId = pathname.split("/")[3] || "";
        const body = await this.parseJsonBody(req);
        const decision = body.decision === "reject" ? "rejected" : "approved";
        let approverUserId = auth.principal.id;
        const existingUser = await this.db.users.get(tenantId, approverUserId);
        if (!existingUser) {
          const fallbackUser = await this.db.users.ensureDevApprover(
            tenantId,
            "44444444-4444-4444-8444-444444444444",
            "approver@authorized-company.com"
          );
          approverUserId = fallbackUser.id;
        }
        const result = await this.approvalService.decide(
          tenantId,
          approvalId,
          decision,
          approverUserId
        );
        if (!result) {
          this.sendJson(res, 400, { error: "Approval not found or already decided." });
          return;
        }
        this.sendJson(res, 200, { approval: result });
        return;
      }

      // 9. Decisions, Executions, and Audit Events
      if (pathname === "/v1/decisions" && req.method === "GET") {
        const limit = Number(parsedUrl.searchParams.get("limit") ?? 50);
        const decisions = await this.db.decisions.list(tenantId, limit);
        this.sendJson(res, 200, { decisions });
        return;
      }

      if (pathname === "/v1/executions" && req.method === "GET") {
        const limit = Number(parsedUrl.searchParams.get("limit") ?? 50);
        const executions = await this.db.executions.list(tenantId, limit);
        this.sendJson(res, 200, { executions });
        return;
      }

      if (pathname === "/v1/audit-events" && req.method === "GET") {
        const limit = Number(parsedUrl.searchParams.get("limit") ?? 50);
        const events = await this.auditService.listEvents(tenantId, limit);
        this.sendJson(res, 200, { events });
        return;
      }

      // 10. Policy Simulate
      if (pathname === "/v1/policy/simulate" && req.method === "POST") {
        const body = await this.parseJsonBody(req);
        const decision = await this.policyEngine.evaluate(body.input);
        this.sendJson(res, 200, { simulated_decision: decision });
        return;
      }

      // 11. Downstream synthetic server telemetry
      if (pathname === "/v1/downstream/stats" && req.method === "GET") {
        if (this.config.DOWNSTREAM_MCP_URL) {
          const remoteBase = this.config.DOWNSTREAM_MCP_URL.replace(/\/mcp\/?$/, "").replace(/\/+$/, "");
          const remoteResp = await fetch(`${remoteBase}/stats`, {
            signal: AbortSignal.timeout(3000),
          });
          const remoteJson = await remoteResp.json();
          this.sendJson(res, remoteResp.status, remoteJson, req);
          return;
        }
        this.sendJson(res, 200, {
          stats: demoMcpServer.getStats(),
          outbox: demoMcpServer.getOutbox(),
        }, req);
        return;
      }

      this.sendJson(res, 404, { error: "Route not found" });
    } catch (err: any) {
      this.sendJson(res, 500, { error: { message: err.message } });
    }
  }

  /**
   * Renders the single-page dashboard HTML with real loading, empty, error states,
   * live data from Control API, and human approval action buttons.
   */
  private renderDashboardHtml(): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>BOUNDARY — Security Control Plane</title>
  <style>
    :root {
      --bg: #090d16;
      --surface: #111827;
      --border: #1f2937;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --accent: #3b82f6;
      --danger: #ef4444;
      --warning: #f59e0b;
      --success: #10b981;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; }
    body { background: var(--bg); color: var(--text); padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; flex-wrap: wrap; gap: 12px; }
    h1 { font-size: 1.5rem; font-weight: 700; letter-spacing: -0.5px; }
    .status-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
    .stat-label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 6px; }
    .stat-value { font-size: 1rem; font-weight: 700; }
    .badge { padding: 4px 10px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; display: inline-block; }
    .badge-live { background: rgba(16, 185, 129, 0.2); color: var(--success); border: 1px solid var(--success); }
    .badge-warn { background: rgba(245, 158, 11, 0.2); color: var(--warning); border: 1px solid var(--warning); }
    .badge-deny { background: rgba(239, 68, 68, 0.2); color: var(--danger); border: 1px solid var(--danger); }
    .nav { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
    .tab-btn { background: var(--surface); color: var(--muted); border: 1px solid var(--border); padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }
    .tab-btn.active { color: var(--text); border-color: var(--accent); background: rgba(59, 130, 246, 0.12); }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; margin-bottom: 20px; overflow-x: auto; }
    h2 { margin-bottom: 12px; color: var(--muted); text-transform: uppercase; font-size: 0.75rem; letter-spacing: 1px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    th { text-align: left; padding: 10px; color: var(--muted); border-bottom: 1px solid var(--border); }
    td { padding: 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    tr:last-child td { border-bottom: none; }
    .btn { padding: 6px 12px; border-radius: 4px; font-size: 0.8rem; font-weight: 600; cursor: pointer; border: none; }
    .btn-approve { background: var(--success); color: white; margin-right: 6px; }
    .btn-reject { background: var(--danger); color: white; }
    .empty { padding: 26px; text-align: center; color: var(--muted); font-size: 0.9rem; }
    .code-box { background: #040711; padding: 4px 8px; border-radius: 4px; font-family: monospace; font-size: 0.75rem; color: #a5b4fc; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>BOUNDARY Gateway</h1>
      <p style="color: var(--muted); font-size: 0.85rem;">Deterministic Policy Enforcement Point & Security Control Plane</p>
    </div>
    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
      <span id="hdr-gateway-badge" class="badge badge-live">Checking...</span>
      <span class="code-box" id="hdr-mcp-endpoint">MCP: /mcp</span>
      <button class="tab-btn" onclick="refreshAll()">Refresh Live State</button>
    </div>
  </header>

  <section class="status-grid">
    <div class="stat-card">
      <div class="stat-label">Database (PostgreSQL)</div>
      <div class="stat-value" id="stat-db">Checking...</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Policy Engine (OPA PDP)</div>
      <div class="stat-value" id="stat-opa">Checking...</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Downstream Invocations</div>
      <div class="stat-value" id="stat-downstream">Checking...</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Simulated Outbox Count</div>
      <div class="stat-value" id="stat-outbox">Checking...</div>
    </div>
  </section>

  <div class="nav">
    <button class="tab-btn active" onclick="showTab('approvals', this)">Pending Approvals</button>
    <button class="tab-btn" onclick="showTab('decisions', this)">Decisions</button>
    <button class="tab-btn" onclick="showTab('audit', this)">Audit Events</button>
    <button class="tab-btn" onclick="showTab('executions', this)">Executions & Outbox</button>
    <button class="tab-btn" onclick="showTab('agents', this)">Agents & Tools</button>
    <button class="tab-btn" onclick="showTab('contracts', this)">Intent Contracts</button>
    <button class="tab-btn" onclick="showTab('capabilities', this)">Capabilities</button>
  </div>

  <main id="content">
    <div id="tab-approvals" class="card">
      <h2>Pending Human Approvals</h2>
      <div id="approvals-container">Loading approvals...</div>
      <h2 style="margin-top: 24px;">All Approval History</h2>
      <div id="approvals-history-container">Loading history...</div>
    </div>

    <div id="tab-decisions" class="card" style="display: none;">
      <h2>Policy Authorization Decisions (PDP)</h2>
      <div id="decisions-container">Loading decisions...</div>
    </div>

    <div id="tab-audit" class="card" style="display: none;">
      <h2>Immutable Audit Trail (Hash-Chained)</h2>
      <div id="audit-container">Loading audit events...</div>
    </div>

    <div id="tab-executions" class="card" style="display: none;">
      <h2>Downstream Tool Executions</h2>
      <div id="executions-container">Loading executions...</div>
      <h2 style="margin-top: 24px;">Protected Downstream Simulated Outbox</h2>
      <div id="outbox-container">Loading outbox...</div>
    </div>

    <div id="tab-agents" class="card" style="display: none;">
      <h2>Registered Agents</h2>
      <div id="agents-container">Loading agents...</div>
      <h2 style="margin-top: 24px;">Protected MCP Tools</h2>
      <div id="tools-container">Loading tools...</div>
    </div>

    <div id="tab-contracts" class="card" style="display: none;">
      <h2>Active Intent Contracts & Versions</h2>
      <div id="contracts-container">Loading contracts...</div>
    </div>

    <div id="tab-capabilities" class="card" style="display: none;">
      <h2>Capability Grants (Opaque Hashed)</h2>
      <div id="capabilities-container">Loading capabilities...</div>
    </div>
  </main>

  <script>
    let currentTab = 'approvals';

    function esc(v) {
      return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    function showTab(tabId, btn) {
      currentTab = tabId;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('[id^="tab-"]').forEach(d => d.style.display = 'none');
      document.getElementById('tab-' + tabId).style.display = 'block';
      if (btn) btn.classList.add('active');
      loadTabData(tabId);
    }

    async function loadHealthAndStats() {
      try {
        const [hRes, sRes] = await Promise.all([
          fetch('/health/ready'),
          fetch('/v1/downstream/stats')
        ]);
        const h = await hRes.json();
        const s = await sRes.json();

        const badge = document.getElementById('hdr-gateway-badge');
        badge.textContent = h.status === 'ready' ? 'PEP Gateway Ready' : 'Degraded';
        badge.className = 'badge ' + (h.status === 'ready' ? 'badge-live' : 'badge-deny');

        document.getElementById('stat-db').textContent = h.database || 'unknown';
        document.getElementById('stat-opa').textContent = h.policy_mode || h.policy_engine || 'unknown';
        document.getElementById('hdr-mcp-endpoint').textContent = 'MCP: ' + (h.mcp_endpoint || '/mcp');

        const counts = (s.stats && s.stats.tool_counts) || {};
        document.getElementById('stat-downstream').textContent =
          (s.stats ? s.stats.total_invocations : 0) +
          ' (read:' + (counts.read_report || 0) +
          ', create:' + (counts.create_summary || 0) +
          ', send:' + (counts.send_summary || 0) + ')';
        document.getElementById('stat-outbox').textContent = String(s.stats ? s.stats.outbox_count : 0);
      } catch (e) {
        document.getElementById('hdr-gateway-badge').textContent = 'Error';
      }
    }

    async function loadTabData(tabId) {
      if (tabId === 'approvals') {
        const [pRes, aRes] = await Promise.all([
          fetch('/v1/approvals?status=pending'),
          fetch('/v1/approvals')
        ]);
        const pData = await pRes.json();
        const aData = await aRes.json();
        const container = document.getElementById('approvals-container');
        if (!pData.approvals || pData.approvals.length === 0) {
          container.innerHTML = '<div class="empty">No pending approval requests. All systems within policy.</div>';
        } else {
          let html = '<table><thead><tr><th>Action</th><th>Resource</th><th>Arguments Digest</th><th>Expires At</th><th>Decision</th></tr></thead><tbody>';
          for (const a of pData.approvals) {
            html += '<tr>' +
              '<td><b>' + esc(a.action_key) + '</b></td>' +
              '<td><span class="code-box">' + esc(a.resource_ref) + '</span></td>' +
              '<td><span class="code-box">' + esc(a.arguments_digest.substring(0, 16)) + '...</span></td>' +
              '<td>' + new Date(a.expires_at).toLocaleTimeString() + '</td>' +
              '<td>' +
                '<button class="btn btn-approve" onclick="decideApproval(\\'' + esc(a.id) + '\\', \\'approve\\')">Approve</button>' +
                '<button class="btn btn-reject" onclick="decideApproval(\\'' + esc(a.id) + '\\', \\'reject\\')">Reject</button>' +
              '</td>' +
            '</tr>';
          }
          html += '</tbody></table>';
          container.innerHTML = html;
        }

        const hContainer = document.getElementById('approvals-history-container');
        if (!aData.approvals || aData.approvals.length === 0) {
          hContainer.innerHTML = '<div class="empty">No approval records yet.</div>';
        } else {
          let hHtml = '<table><thead><tr><th>ID</th><th>Action</th><th>Resource</th><th>Status</th><th>Created</th></tr></thead><tbody>';
          for (const a of aData.approvals) {
            hHtml += '<tr>' +
              '<td><span class="code-box">' + esc(a.id.substring(0, 8)) + '...</span></td>' +
              '<td>' + esc(a.action_key) + '</td>' +
              '<td><span class="code-box">' + esc(a.resource_ref) + '</span></td>' +
              '<td><b>' + esc(a.status) + '</b></td>' +
              '<td>' + new Date(a.created_at).toLocaleTimeString() + '</td>' +
            '</tr>';
          }
          hHtml += '</tbody></table>';
          hContainer.innerHTML = hHtml;
        }
      } else if (tabId === 'decisions') {
        const res = await fetch('/v1/decisions?limit=25');
        const data = await res.json();
        const container = document.getElementById('decisions-container');
        if (!data.decisions || data.decisions.length === 0) {
          container.innerHTML = '<div class="empty">No authorization decisions recorded yet.</div>';
          return;
        }
        let html = '<table><thead><tr><th>Time</th><th>Decision</th><th>Action</th><th>Resource</th><th>Reasons</th><th>Correlation ID</th></tr></thead><tbody>';
        for (const d of data.decisions) {
          const bClass = d.decision === 'ALLOW' ? 'badge-live' : (d.decision === 'REQUIRE_APPROVAL' ? 'badge-warn' : 'badge-deny');
          html += '<tr>' +
            '<td>' + new Date(d.created_at || d.evaluated_at).toLocaleTimeString() + '</td>' +
            '<td><span class="badge ' + bClass + '">' + esc(d.decision) + '</span></td>' +
            '<td><b>' + esc(d.action_key) + '</b></td>' +
            '<td><span class="code-box">' + esc(d.resource_ref) + '</span></td>' +
            '<td>' + esc((d.reason_codes || []).join(', ')) + '</td>' +
            '<td><span class="code-box">' + esc((d.correlation_id || '').substring(0, 8)) + '</span></td>' +
          '</tr>';
        }
        html += '</tbody></table>';
        container.innerHTML = html;
      } else if (tabId === 'audit') {
        const res = await fetch('/v1/audit-events?limit=25');
        const data = await res.json();
        const container = document.getElementById('audit-container');
        if (!data.events || data.events.length === 0) {
          container.innerHTML = '<div class="empty">No audit events recorded yet.</div>';
          return;
        }
        let html = '<table><thead><tr><th>Time</th><th>Event Type</th><th>Actor</th><th>Entity</th><th>Correlation ID</th><th>Event Hash</th></tr></thead><tbody>';
        for (const e of data.events) {
          html += '<tr>' +
            '<td>' + new Date(e.created_at).toLocaleTimeString() + '</td>' +
            '<td><b>' + esc(e.event_type) + '</b></td>' +
            '<td>' + esc(e.actor_type) + ' (' + esc((e.actor_id || '').substring(0, 8)) + ')</td>' +
            '<td>' + esc(e.entity_type) + '</td>' +
            '<td><span class="code-box">' + esc(e.correlation_id ? e.correlation_id.substring(0, 8) : 'none') + '</span></td>' +
            '<td><span class="code-box">' + esc((e.event_hash || '').substring(0, 12)) + '...</span></td>' +
          '</tr>';
        }
        html += '</tbody></table>';
        container.innerHTML = html;
      } else if (tabId === 'executions') {
        const [res, sRes] = await Promise.all([
          fetch('/v1/executions?limit=25'),
          fetch('/v1/downstream/stats')
        ]);
        const data = await res.json();
        const sData = await sRes.json();
        const container = document.getElementById('executions-container');
        if (!data.executions || data.executions.length === 0) {
          container.innerHTML = '<div class="empty">No downstream executions recorded yet.</div>';
        } else {
          let html = '<table><thead><tr><th>Time</th><th>Status</th><th>Idempotency Key</th><th>Result Digest</th></tr></thead><tbody>';
          for (const ex of data.executions) {
            html += '<tr>' +
              '<td>' + new Date(ex.started_at).toLocaleTimeString() + '</td>' +
              '<td><span class="badge ' + (ex.status === 'succeeded' ? 'badge-live' : 'badge-deny') + '">' + esc(ex.status) + '</span></td>' +
              '<td><span class="code-box">' + esc(ex.idempotency_key) + '</span></td>' +
              '<td><span class="code-box">' + esc(ex.result_digest ? ex.result_digest.substring(0, 16) + '...' : 'none') + '</span></td>' +
            '</tr>';
          }
          html += '</tbody></table>';
          container.innerHTML = html;
        }
        const outboxContainer = document.getElementById('outbox-container');
        const outbox = sData.outbox || [];
        if (outbox.length === 0) {
          outboxContainer.innerHTML = '<div class="empty">Simulated outbox is empty (0 messages sent).</div>';
        } else {
          let oHtml = '<table><thead><tr><th>Message ID</th><th>Summary URI</th><th>Recipient</th><th>Status</th><th>Sent At</th></tr></thead><tbody>';
          for (const m of outbox) {
            oHtml += '<tr>' +
              '<td><span class="code-box">' + esc(m.id.substring(0, 8)) + '</span></td>' +
              '<td><span class="code-box">' + esc(m.summary_path) + '</span></td>' +
              '<td><b>' + esc(m.recipient) + '</b></td>' +
              '<td>' + esc(m.status) + '</td>' +
              '<td>' + new Date(m.sent_at).toLocaleTimeString() + '</td>' +
            '</tr>';
          }
          oHtml += '</tbody></table>';
          outboxContainer.innerHTML = oHtml;
        }
      } else if (tabId === 'agents') {
        const [aRes, tRes] = await Promise.all([
          fetch('/v1/agents'),
          fetch('/v1/gateway/tools')
        ]);
        const aData = await aRes.json();
        const tData = await tRes.json();
        const aContainer = document.getElementById('agents-container');
        if (!aData.agents || aData.agents.length === 0) {
          aContainer.innerHTML = '<div class="empty">No agents registered.</div>';
        } else {
          let html = '<table><thead><tr><th>Name</th><th>Runtime</th><th>Status</th><th>Agent ID</th></tr></thead><tbody>';
          for (const a of aData.agents) {
            html += '<tr><td><b>' + esc(a.name) + '</b></td><td>' + esc(a.runtime_type) + '</td><td>' + esc(a.status) + '</td><td><span class="code-box">' + esc(a.id) + '</span></td></tr>';
          }
          html += '</tbody></table>';
          aContainer.innerHTML = html;
        }
        const tContainer = document.getElementById('tools-container');
        if (!tData.tools || tData.tools.length === 0) {
          tContainer.innerHTML = '<div class="empty">No tools registered.</div>';
        } else {
          let tHtml = '<table><thead><tr><th>Tool Name</th><th>Description</th></tr></thead><tbody>';
          for (const t of tData.tools) {
            tHtml += '<tr><td><b>' + esc(t.name) + '</b></td><td>' + esc(t.description) + '</td></tr>';
          }
          tHtml += '</tbody></table>';
          tContainer.innerHTML = tHtml;
        }
      } else if (tabId === 'contracts') {
        const res = await fetch('/v1/contracts');
        const data = await res.json();
        const container = document.getElementById('contracts-container');
        if (!data.contracts || data.contracts.length === 0) {
          container.innerHTML = '<div class="empty">No contracts configured.</div>';
          return;
        }
        let html = '<table><thead><tr><th>Name</th><th>Status</th><th>Created At</th></tr></thead><tbody>';
        for (const c of data.contracts) {
          html += '<tr><td><b>' + esc(c.name) + '</b></td><td>' + esc(c.status) + '</td><td>' + new Date(c.created_at).toLocaleDateString() + '</td></tr>';
        }
        html += '</tbody></table>';
        container.innerHTML = html;
      } else if (tabId === 'capabilities') {
        const res = await fetch('/v1/capabilities');
        const data = await res.json();
        const container = document.getElementById('capabilities-container');
        if (!data.capabilities || data.capabilities.length === 0) {
          container.innerHTML = '<div class="empty">No capabilities active.</div>';
          return;
        }
        let html = '<table><thead><tr><th>Audience</th><th>Actions</th><th>Uses</th><th>Expires At</th><th>Status</th></tr></thead><tbody>';
        for (const cap of data.capabilities) {
          html += '<tr>' +
            '<td>' + esc(cap.audience) + '</td>' +
            '<td>' + esc((cap.actions || []).join(', ')) + '</td>' +
            '<td>' + esc(cap.uses) + '</td>' +
            '<td>' + new Date(cap.expires_at).toLocaleTimeString() + '</td>' +
            '<td>' + (cap.revoked_at ? '<span style="color:var(--danger)">Revoked</span>' : '<span style="color:var(--success)">Active</span>') + '</td>' +
          '</tr>';
        }
        html += '</tbody></table>';
        container.innerHTML = html;
      }
    }

    async function decideApproval(id, decision) {
      const res = await fetch('/v1/approvals/' + id + '/decision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision })
      });
      if (res.ok) {
        refreshAll();
      } else {
        alert('Failed to submit approval decision.');
      }
    }

    async function refreshAll() {
      await Promise.all([loadHealthAndStats(), loadTabData(currentTab)]);
    }

    refreshAll();
  </script>
</body>
</html>`;
  }
}

export const defaultControlApiServer = new ControlApiServer();

const isMainEntry =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  (async () => {
    const config = loadConfig();
    const db = await getDatabase(config.DATABASE_URL);
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    await db.applyMigrations(path.join(repoRoot, "migrations"));

    const gateway = new BoundaryGateway({ db, config });
    await gateway.initializeReportGuardian();

    const controlApi = new ControlApiServer({ config, db, gateway });
    const listenPort = Number(process.env["PORT"] || config.CONTROL_API_PORT);
    const port = await controlApi.start(listenPort, config.BOUNDARY_HOST);
    console.log(`[BOUNDARY Control API] Dashboard UI: http://${config.BOUNDARY_HOST}:${port}/`);
    console.log(`[BOUNDARY Control API] MCP Endpoint: http://${config.BOUNDARY_HOST}:${port}/mcp`);
  })().catch((err) => {
    console.error("[BOUNDARY Control API] Fatal startup error:", err);
    process.exit(1);
  });
}
