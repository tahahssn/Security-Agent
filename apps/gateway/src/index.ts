import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  AuthorizationInput,
  AuthorizationDecision,
  Contract,
  ContractVersion,
  DECISION_ENUM,
  REASON_CODES,
  hashArguments,
  hashContractDocument,
  sha256Hex,
  canonicalJsonStringify,
} from "@boundary/contracts";
import { Config, loadConfig } from "@boundary/config";
import { DatabaseAdapter, getDatabase, defaultDatabase } from "@boundary/database";
import { IdentityProvider, defaultIdentityProvider } from "@boundary/identity";
import { PolicyEngine, OpaClient } from "@boundary/policy";
import {
  ConnectorRegistry,
  defaultConnectorRegistry,
  SyntheticConnector,
  HttpDownstreamConnector,
} from "@boundary/connectors";
import { CapabilityService } from "@boundary/capabilities";
import { ApprovalService } from "@boundary/approvals";
import { AuditService } from "@boundary/audit";
import { ExecutionService } from "@boundary/execution";
import { demoMcpServer, SyntheticMcpServer } from "../../demo-mcp-server/src/index.js";
import { handleMcpHttpRequest } from "./mcp-http.js";

export interface GatewayToolCallParams {
  toolName: string;
  arguments: Record<string, unknown>;
  authHeaderOrKey?: string;
  capabilityToken?: string;
  approvalId?: string;
  correlationId?: string;
}

export interface GatewayToolCallResponse {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
  decision?: {
    decision: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
    reason_codes: string[];
    correlation_id: string;
    approval_id?: string;
  };
}

export class BoundaryGateway {
  private readonly config: Config;
  private readonly db: DatabaseAdapter;
  private readonly identityProvider: IdentityProvider;
  private readonly policyEngine: PolicyEngine;
  private readonly connectorRegistry: ConnectorRegistry;
  private readonly capabilityService: CapabilityService;
  private readonly approvalService: ApprovalService;
  private readonly auditService: AuditService;
  private readonly executionService: ExecutionService;

  constructor(options: {
    config?: Config;
    db?: DatabaseAdapter;
    identityProvider?: IdentityProvider;
    policyEngine?: PolicyEngine;
    connectorRegistry?: ConnectorRegistry;
  } = {}) {
    this.config = options.config ?? loadConfig();
    this.db = options.db ?? defaultDatabase;
    this.identityProvider = options.identityProvider ?? defaultIdentityProvider;
    this.policyEngine =
      options.policyEngine ??
      new PolicyEngine(
        this.config.PREFER_OPA
          ? {
              opaClient: new OpaClient({
                opaUrl: this.config.OPA_URL,
                decisionPath: this.config.OPA_DECISION_PATH,
                timeoutMs: this.config.OPA_TIMEOUT_MS,
              }),
              preferOpa: true,
              failClosedOnOpaFailure: this.config.FAIL_CLOSED_ON_OPA,
            }
          : {}
      );
    this.connectorRegistry = options.connectorRegistry ?? defaultConnectorRegistry;
    this.capabilityService = new CapabilityService(this.db, this.config);
    this.approvalService = new ApprovalService(this.db);
    this.auditService = new AuditService(this.db);
    this.executionService = new ExecutionService(this.db);
  }

  /**
   * Initializes default synthetic server and tools if not already registered.
   */
  public async initializeDefaults(
    tenantId: string,
    downstreamServer?: SyntheticMcpServer
  ): Promise<void> {
    const serverId = "22222222-2222-4222-8222-222222222222";
    const remoteDownstreamUrl =
      !downstreamServer && this.config.DOWNSTREAM_MCP_URL
        ? this.config.DOWNSTREAM_MCP_URL.replace(/\/mcp\/?$/, "")
        : undefined;

    let server = await this.db.mcpServers.get(tenantId, serverId);
    if (!server) {
      server = await this.db.mcpServers.create({
        id: serverId,
        tenant_id: tenantId,
        name: "demo-sandbox",
        transport: remoteDownstreamUrl ? "streamable_http" : "stdio",
        endpoint: remoteDownstreamUrl ?? null,
        status: "active",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }

    const connector = remoteDownstreamUrl
      ? new HttpDownstreamConnector(serverId, tenantId, remoteDownstreamUrl)
      : new SyntheticConnector(serverId, tenantId, downstreamServer ?? demoMcpServer);
    this.connectorRegistry.registerServer(server, connector);
    const tools = await this.connectorRegistry.discoverAndRegisterTools(serverId);
    for (const t of tools) {
      const persisted = await this.db.mcpTools.upsert(t);
      this.connectorRegistry.setTool(serverId, persisted);
    }
  }

  /**
   * Initializes the default Report Guardian tenant, agent, MCP tools, and Intent Contract
   * if not already present (idempotent dev/demo bootstrap).
   */
  public async initializeReportGuardian(
    tenantId: string = "11111111-1111-4111-8111-111111111111",
    agentId: string = "33333333-3333-4333-8333-333333333333",
    downstreamServer?: SyntheticMcpServer
  ): Promise<void> {
    const existingTenant = await this.db.tenants.get(tenantId);
    if (!existingTenant) {
      await this.db.tenants.create({
        id: tenantId,
        name: "boundary-guardian-tenant",
        status: "active",
        created_at: new Date().toISOString(),
      });
    }

    await this.db.users.ensureDevApprover(
      tenantId,
      "44444444-4444-4444-8444-444444444444",
      "approver@authorized-company.com"
    );

    const existingAgent = await this.db.agents.get(tenantId, agentId);
    if (!existingAgent) {
      await this.db.agents.create({
        id: agentId,
        tenant_id: tenantId,
        name: "boundary-report-guardian",
        runtime_type: "bedrock-agentcore-strands",
        credential_hash: sha256Hex(this.config.BOUNDARY_DEV_API_KEY),
        status: "active",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }

    await this.initializeDefaults(tenantId, downstreamServer);

    const existingContract = await this.db.contracts.getActiveVersionForAgent(tenantId, agentId);
    if (!existingContract) {
      const contractId = "55555555-5555-4555-8555-555555555555";
      const now = new Date().toISOString();
      const contractDoc = {
        contract_id: contractId,
        tenant_id: tenantId,
        agent_id: agentId,
        version: 1,
        description: "BOUNDARY Report Guardian v1 Policy: read approved reports, create summaries in outbox, send only to approved recipients with human approval.",
        rules: [
          {
            effect: "allow" as const,
            action: "report.read",
            resource: "sandbox://reports/*",
            description: "May read approved synthetic reports.",
          },
          {
            effect: "deny" as const,
            action: "report.read",
            resource: "sandbox://reports/restricted_*",
            description: "Never read restricted or confidential files.",
          },
          {
            effect: "allow" as const,
            action: "summary.create",
            resource: "sandbox://reports/*",
            conditions: {
              output_prefix: "sandbox://outbox/",
            },
            description: "May create summaries only in approved sandbox://outbox/ location.",
          },
          {
            effect: "require_approval" as const,
            action: "summary.send",
            resource: "sandbox://outbox/*",
            conditions: {
              allowed_recipients: [
                "execs@authorized-company.com",
                "*@authorized-company.com",
              ],
            },
            description: "Sending summaries requires human approval and an approved recipient.",
          },
        ],
        expires_at: "2029-12-31T23:59:59.000Z",
      };

      const contract: Contract = {
        id: contractId,
        tenant_id: tenantId,
        name: "Report Guardian Intent Policy",
        status: "active",
        created_by: null,
        created_at: now,
        updated_at: now,
      };

      const contractVersion: ContractVersion = {
        id: crypto.randomUUID(),
        tenant_id: tenantId,
        contract_id: contractId,
        version: 1,
        schema_version: 1,
        document: contractDoc,
        document_hash: hashContractDocument(contractDoc),
        status: "published",
        created_at: now,
      };

      await this.db.contracts.create(contract, contractVersion).catch(async () => {
        // Ignore duplicate concurrent bootstrap race
      });
    }
  }

  /**
   * Starts a standalone MCP Streamable HTTP server for BOUNDARY Gateway.
   */
  public async startMcpHttpServer(
    port: number = this.config.GATEWAY_PORT,
    host: string = this.config.BOUNDARY_HOST
  ): Promise<{ server: http.Server; port: number }> {
    const server = http.createServer(async (req, res) => {
      const urlPath = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`).pathname;
      if (urlPath === "/health/live") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "live", service: "boundary-gateway" }));
        return;
      }
      if (urlPath === "/health/ready") {
        const dbReady = await this.db.isAvailable();
        res.writeHead(dbReady ? 200 : 503, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: dbReady ? "ready" : "degraded", service: "boundary-gateway" }));
        return;
      }
      if (urlPath === "/mcp") {
        await handleMcpHttpRequest(req, res, this, this.identityProvider);
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    });

    await new Promise<void>((resolve, reject) => {
      server.listen(port, host, () => resolve());
      server.on("error", reject);
    });
    const addr = server.address() as { port: number };
    return { server, port: addr.port };
  }

  /**
   * MCP Tool Discovery endpoint: tools/list.
   * Returns registered tools mapped for the authenticated tenant.
   */
  public async listTools(authHeaderOrKey?: string) {
    const auth = this.identityProvider.authenticate(authHeaderOrKey);
    if (!auth.authenticated || !auth.principal) {
      throw new Error("Unauthorized: Invalid agent credentials for tool discovery.");
    }
    const tenantId = auth.principal.tenant_id;
    const tools = this.connectorRegistry.listTools(tenantId).filter((t) => t.enabled);

    return {
      tools: tools.map((t) => ({
        name: t.tool_name,
        description: `BOUNDARY protected action: ${t.action_key}`,
        inputSchema: t.schema_json,
      })),
    };
  }

  /**
   * The Mandatory 17-Step Policy Enforcement Pipeline for every tool call.
   */
  public async handleToolCall(params: GatewayToolCallParams): Promise<GatewayToolCallResponse> {
    const correlationId = params.correlationId ?? crypto.randomUUID();
    const startTime = new Date().toISOString();

    // 1 & 2. Authenticate the calling principal
    const auth = this.identityProvider.authenticate(params.authHeaderOrKey);
    if (!auth.authenticated || !auth.principal) {
      return {
        isError: true,
        content: [{ type: "text", text: `BOUNDARY Security Error: ${auth.error ?? "Authentication failed."}` }],
        decision: {
          decision: "DENY",
          reason_codes: [auth.reasonCode ?? REASON_CODES.UNAUTHENTICATED],
          correlation_id: correlationId,
        },
      };
    }

    // 3. Resolve trusted tenant and agent identity (NEVER caller-supplied)
    const principal = auth.principal;
    const tenantId = principal.tenant_id;
    const agentId = principal.id;

    // 4. Resolve registered downstream server and tool
    const allTools = this.connectorRegistry.listTools(tenantId);
    const registeredTool = allTools.find((t) => t.tool_name === params.toolName);

    if (!registeredTool) {
      await this.auditService.recordEvent({
        tenantId,
        eventType: "TOOL_CALL_REJECTED",
        actorType: "agent",
        actorId: agentId,
        entityType: "tool",
        entityId: params.toolName,
        correlationId,
        eventData: {
          reason: REASON_CODES.UNKNOWN_TOOL,
          tool_name: params.toolName,
        },
      });

      return {
        isError: true,
        content: [{ type: "text", text: `BOUNDARY Security Error: Unknown or unregistered tool '${params.toolName}'.` }],
        decision: {
          decision: "DENY",
          reason_codes: [REASON_CODES.UNKNOWN_TOOL],
          correlation_id: correlationId,
        },
      };
    }

    if (!registeredTool.enabled) {
      return {
        isError: true,
        content: [{ type: "text", text: `BOUNDARY Security Error: Tool '${params.toolName}' is disabled.` }],
        decision: {
          decision: "DENY",
          reason_codes: [REASON_CODES.TOOL_DISABLED],
          correlation_id: correlationId,
        },
      };
    }

    // 5. Validate tool arguments against registered schema
    const rawArgs = params.arguments ?? {};
    const args: Record<string, unknown> = { ...rawArgs };
    const effectiveApprovalId =
      params.approvalId ??
      (typeof args["approval_id"] === "string" ? args["approval_id"] : undefined);
    delete args["approval_id"];

    const resourceParamKey = registeredTool.resource_mapping_key;
    const resourceVal = args[resourceParamKey];
    if (typeof resourceVal !== "string" || !resourceVal.trim()) {
      return {
        isError: true,
        content: [{ type: "text", text: `BOUNDARY Validation Error: Missing required resource parameter '${resourceParamKey}'.` }],
        decision: {
          decision: "DENY",
          reason_codes: [REASON_CODES.INVALID_ARGUMENTS],
          correlation_id: correlationId,
        },
      };
    }

    // 6. Canonicalize action and resource
    const canonicalAction = registeredTool.action_key;
    const canonicalResource = String(resourceVal).trim();
    if (canonicalResource.includes("..")) {
      await this.auditService.recordEvent({
        tenantId,
        eventType: "AUTHORIZATION_DENIED",
        actorType: "agent",
        actorId: agentId,
        entityType: "tool",
        entityId: registeredTool.id,
        correlationId,
        eventData: { reason: REASON_CODES.RESOURCE_OUTSIDE_CONTRACT, resource: canonicalResource },
      });
      return {
        isError: true,
        content: [{ type: "text", text: `BOUNDARY Security Error (${REASON_CODES.RESOURCE_OUTSIDE_CONTRACT}): Path traversal detected in resource '${canonicalResource}'.` }],
        decision: {
          decision: "DENY",
          reason_codes: [REASON_CODES.RESOURCE_OUTSIDE_CONTRACT],
          correlation_id: correlationId,
        },
      };
    }
    const argsDigest = hashArguments(args);

    // 7. Resolve active Intent Contract and Capability
    const activeContractVersion = await this.db.contracts.getActiveVersionForAgent(tenantId, agentId);
    if (!activeContractVersion) {
      await this.auditService.recordEvent({
        tenantId,
        eventType: "AUTHORIZATION_DENIED",
        actorType: "agent",
        actorId: agentId,
        entityType: "contract",
        entityId: "none",
        correlationId,
        eventData: { reason: REASON_CODES.CONTRACT_NOT_FOUND, action: canonicalAction },
      });

      return {
        isError: true,
        content: [{ type: "text", text: "BOUNDARY Security Error: No active Intent Contract published for this agent." }],
        decision: {
          decision: "DENY",
          reason_codes: [REASON_CODES.CONTRACT_NOT_FOUND],
          correlation_id: correlationId,
        },
      };
    }

    let validatedCapability = undefined;
    if (params.capabilityToken) {
      const capValidation = await this.capabilityService.validateToken(params.capabilityToken, {
        tenantId,
        agentId,
        audience: "boundary-gateway",
        action: canonicalAction,
        resource: canonicalResource,
      });

      if (!capValidation.valid) {
        await this.auditService.recordEvent({
          tenantId,
          eventType: "AUTHORIZATION_DENIED",
          actorType: "agent",
          actorId: agentId,
          entityType: "capability",
          entityId: "presented",
          correlationId,
          eventData: { reason: capValidation.reasonCode ?? REASON_CODES.CAPABILITY_SCOPE_MISMATCH },
        });
        return {
          isError: true,
          content: [{ type: "text", text: `BOUNDARY Security Error (${capValidation.reasonCode ?? REASON_CODES.CAPABILITY_SCOPE_MISMATCH}): Invalid capability token: ${capValidation.error}` }],
          decision: {
            decision: "DENY",
            reason_codes: [capValidation.reasonCode ?? REASON_CODES.CAPABILITY_SCOPE_MISMATCH],
            correlation_id: correlationId,
          },
        };
      }
      validatedCapability = capValidation.capability;
    }

    // 8. Build trusted authorization input
    let approvalRecord = null;
    if (effectiveApprovalId) {
      approvalRecord = await this.approvalService.get(tenantId, effectiveApprovalId);
    }

    const toIso = (v: unknown): string | null | undefined => {
      if (v === null || v === undefined) return v as null | undefined;
      return v instanceof Date ? v.toISOString() : String(v);
    };

    const authzInput: AuthorizationInput = {
      action: canonicalAction,
      resource: canonicalResource,
      arguments: args,
      arguments_digest: argsDigest,
      identity: {
        tenant_id: tenantId,
        agent_id: agentId,
        principal_id: principal.id,
        principal_type: principal.type,
      },
      context: {
        correlation_id: correlationId,
        environment: this.config.NODE_ENV,
        caller_type: principal.type,
        timestamp: startTime,
      },
      contract: {
        contract_id: activeContractVersion.contract_id,
        version: activeContractVersion.version,
        tenant_id: activeContractVersion.tenant_id,
        agent_id: activeContractVersion.document.agent_id,
        status: activeContractVersion.status,
        expires_at: toIso(activeContractVersion.document.expires_at),
        rules: activeContractVersion.document.rules,
      },
      capability: validatedCapability
        ? {
            id: validatedCapability.id,
            actions: validatedCapability.actions,
            resource_constraints: validatedCapability.resource_constraints,
            audience: validatedCapability.audience,
            expires_at: toIso(validatedCapability.expires_at),
            revoked: !!validatedCapability.revoked_at,
          }
        : undefined,
      approval: approvalRecord
        ? {
            id: approvalRecord.id,
            status: approvalRecord.status,
            action_key: approvalRecord.action_key,
            resource_ref: approvalRecord.resource_ref,
            arguments_digest: approvalRecord.arguments_digest,
            expires_at: toIso(approvalRecord.expires_at)!,
            consumed_at: toIso(approvalRecord.consumed_at),
          }
        : undefined,
    };

    // 9. Evaluate policy through OPA / Deterministic Engine
    const decision = await this.policyEngine.evaluate(authzInput);
    decision.tool_id = registeredTool.id;
    decision.contract_version_id = activeContractVersion.id;
    decision.capability_id = validatedCapability?.id ?? null;

    // Persist authorization decision record
    await this.db.decisions.create(decision);

    // Record audit event for authorization decision
    await this.auditService.recordEvent({
      tenantId,
      eventType: "AUTHORIZATION_DECISION",
      actorType: "agent",
      actorId: agentId,
      entityType: "tool",
      entityId: registeredTool.id,
      correlationId,
      eventData: {
        action: canonicalAction,
        resource: canonicalResource,
        decision: decision.decision,
        reason_codes: decision.reason_codes,
        pdp_latency_ms: decision.pdp_latency_ms,
      },
    });

    // 10. Deny immediately if DENY
    if (decision.decision === DECISION_ENUM.DENY) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `BOUNDARY Access Denied: Action '${canonicalAction}' on resource '${canonicalResource}' was denied by policy. Reasons: [${decision.reason_codes.join(", ")}].`,
          },
        ],
        decision: {
          decision: "DENY",
          reason_codes: decision.reason_codes,
          correlation_id: correlationId,
        },
      };
    }

    // 11. Create pending approval if REQUIRE_APPROVAL and no valid approved approval
    if (decision.decision === DECISION_ENUM.REQUIRE_APPROVAL) {
      const pendingApproval = await this.approvalService.createRequest({
        tenantId,
        agentId,
        actionKey: canonicalAction,
        resourceRef: canonicalResource,
        arguments: args,
        policyVersionId: activeContractVersion.id,
      });

      await this.auditService.recordEvent({
        tenantId,
        eventType: "APPROVAL_REQUEST_CREATED",
        actorType: "agent",
        actorId: agentId,
        entityType: "approval",
        entityId: pendingApproval.id,
        correlationId,
        eventData: {
          action: canonicalAction,
          resource: canonicalResource,
          arguments_digest: argsDigest,
        },
      });

      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `BOUNDARY Policy Notice: Action '${canonicalAction}' requires human approval before execution. Approval Request ID: ${pendingApproval.id}. Execute again with approvalId after approval.`,
          },
        ],
        decision: {
          decision: "REQUIRE_APPROVAL",
          reason_codes: decision.reason_codes,
          correlation_id: correlationId,
          approval_id: pendingApproval.id,
        },
      };
    }

    // 12 & 13. If approval was used to satisfy REQUIRE_APPROVAL, consume it atomically
    if (effectiveApprovalId) {
      const consumption = await this.approvalService.consumeAtomic(
        tenantId,
        effectiveApprovalId,
        args
      );

      if (!consumption.success) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `BOUNDARY Security Error: Approval cannot be used: ${consumption.error}`,
            },
          ],
          decision: {
            decision: "DENY",
            reason_codes: [consumption.error ?? REASON_CODES.APPROVAL_REPLAY_DETECTED],
            correlation_id: correlationId,
          },
        };
      }

      await this.auditService.recordEvent({
        tenantId,
        eventType: "APPROVAL_CONSUMED",
        actorType: "agent",
        actorId: agentId,
        entityType: "approval",
        entityId: effectiveApprovalId,
        correlationId,
        eventData: { action: canonicalAction, arguments_digest: argsDigest },
      });
    }

    // Increment capability uses if capability used
    if (validatedCapability) {
      await this.capabilityService.recordUse(tenantId, validatedCapability.id);
    }

    // 14. Resolve downstream connector
    const connector = this.connectorRegistry.getConnector(registeredTool.server_id);
    if (!connector) {
      return {
        isError: true,
        content: [{ type: "text", text: "BOUNDARY Connector Error: Downstream server connector unavailable." }],
        decision: {
          decision: "DENY",
          reason_codes: ["CONNECTOR_UNAVAILABLE"],
          correlation_id: correlationId,
        },
      };
    }

    // 15, 16 & 17. Execute downstream call through ExecutionService and return sanitized results
    const execResult = await this.executionService.execute({
      tenantId,
      decisionId: decision.id,
      approvalId: effectiveApprovalId ?? null,
      toolName: registeredTool.tool_name,
      arguments: args,
      connector,
      correlationId,
      auditService: this.auditService,
    });

    return {
      content: execResult.downstreamResult.content,
      isError: execResult.downstreamResult.isError,
      decision: {
        decision: "ALLOW",
        reason_codes: decision.reason_codes,
        correlation_id: correlationId,
      },
    };
  }
}

export * from "./mcp-http.js";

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
    const listenPort = Number(process.env["PORT"] || config.GATEWAY_PORT);
    const { port } = await gateway.startMcpHttpServer(listenPort, config.BOUNDARY_HOST);
    console.log(
      `[BOUNDARY Gateway] Listening on http://${config.BOUNDARY_HOST}:${port}/mcp (OPA prefer=${config.PREFER_OPA}, failClosed=${config.FAIL_CLOSED_ON_OPA})`
    );
  })().catch((err) => {
    console.error("[BOUNDARY Gateway] Fatal startup error:", err);
    process.exit(1);
  });
}
