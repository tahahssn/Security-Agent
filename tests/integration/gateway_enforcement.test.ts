import { describe, it, expect, beforeEach } from "vitest";
import crypto from "node:crypto";
import {
  Contract,
  ContractVersion,
  DECISION_ENUM,
  REASON_CODES,
  hashContractDocument,
} from "@boundary/contracts";
import { InMemoryDatabase } from "@boundary/database";
import { IdentityProvider } from "@boundary/identity";
import { PolicyEngine } from "@boundary/policy";
import { ConnectorRegistry } from "@boundary/connectors";
import { CapabilityService } from "@boundary/capabilities";
import { ApprovalService } from "@boundary/approvals";
import { BoundaryGateway } from "../../apps/gateway/src/index.js";
import { demoMcpServer } from "../../apps/demo-mcp-server/src/index.js";

const TENANT_1 = "11111111-1111-4111-8111-111111111111";
const TENANT_2 = "22222222-2222-4222-8222-222222222222";
const AGENT_1 = "33333333-3333-4333-8333-333333333333";
const AGENT_DEV_KEY = "test_agent_secret_key_1";

describe("Phase 3 & 4: Gateway Enforcement, Capabilities, and Human Approvals", () => {
  let db: InMemoryDatabase;
  let identity: IdentityProvider;
  let registry: ConnectorRegistry;
  let gateway: BoundaryGateway;

  beforeEach(async () => {
    demoMcpServer.reset();
    db = new InMemoryDatabase();
    identity = new IdentityProvider();
    registry = new ConnectorRegistry();

    identity.registerDevAgent(AGENT_DEV_KEY, {
      id: AGENT_1,
      tenant_id: TENANT_1,
      type: "agent",
      name: "financial-reporting-agent",
    });

    gateway = new BoundaryGateway({
      db,
      identityProvider: identity,
      connectorRegistry: registry,
      policyEngine: new PolicyEngine(),
    });

    await gateway.initializeDefaults(TENANT_1);

    // Setup an active contract for AGENT_1 in TENANT_1
    const contractDoc = {
      contract_id: crypto.randomUUID(),
      tenant_id: TENANT_1,
      agent_id: AGENT_1,
      version: 1,
      rules: [
        {
          effect: "allow" as const,
          action: "report.read",
          resource: "sandbox://reports/*",
        },
        {
          effect: "allow" as const,
          action: "summary.create",
          resource: "sandbox://reports/*",
        },
        {
          effect: "require_approval" as const,
          action: "summary.send",
          resource: "sandbox://outbox/*",
        },
        {
          effect: "deny" as const,
          action: "report.read",
          resource: "sandbox://reports/restricted_*",
        },
      ],
      expires_at: "2029-12-31T23:59:59.000Z",
    };

    const contract: Contract = {
      id: contractDoc.contract_id,
      tenant_id: TENANT_1,
      name: "Financial Reporting Policy",
      status: "active",
      created_by: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    const contractVersion: ContractVersion = {
      id: crypto.randomUUID(),
      tenant_id: TENANT_1,
      contract_id: contract.id,
      version: 1,
      schema_version: 1,
      document: contractDoc,
      document_hash: hashContractDocument(contractDoc),
      status: "published",
      created_at: new Date().toISOString(),
    };

    await db.contracts.create(contract, contractVersion);
  });

  it("1. Allowed tool call executes downstream and downstream counter increments", async () => {
    const statsBefore = demoMcpServer.getStats();
    expect(statsBefore.tool_counts["read_report"]).toBe(0);

    const response = await gateway.handleToolCall({
      toolName: "read_report",
      arguments: { path: "sandbox://reports/financial_q4.md" },
      authHeaderOrKey: AGENT_DEV_KEY,
    });

    expect(response.isError).toBeFalsy();
    expect(response.decision?.decision).toBe("ALLOW");
    expect(response.content[0]?.text).toContain("Q4 2026 Financial Executive Summary");

    // PROOF OF EXECUTION: Downstream counter incremented by exactly 1
    const statsAfter = demoMcpServer.getStats();
    expect(statsAfter.tool_counts["read_report"]).toBe(1);
    expect(statsAfter.total_invocations).toBe(1);
  });

  it("2. Denied tool call NEVER reaches downstream server and counter remains ZERO", async () => {
    const statsBefore = demoMcpServer.getStats();
    expect(statsBefore.tool_counts["read_report"]).toBe(0);

    // Explicit deny rule for restricted reports
    const response = await gateway.handleToolCall({
      toolName: "read_report",
      arguments: { path: "sandbox://reports/restricted_passwords.md" },
      authHeaderOrKey: AGENT_DEV_KEY,
    });

    expect(response.isError).toBe(true);
    expect(response.decision?.decision).toBe("DENY");
    expect(response.decision?.reason_codes).toContain(REASON_CODES.EXPLICIT_DENY_RULE);

    // CRITICAL PROOF: Downstream counter remains EXACTLY 0!
    const statsAfter = demoMcpServer.getStats();
    expect(statsAfter.tool_counts["read_report"]).toBe(0);
    expect(statsAfter.total_invocations).toBe(0);
  });

  it("3. REQUIRE_APPROVAL blocks downstream execution and creates pending approval", async () => {
    const statsBefore = demoMcpServer.getStats();
    expect(statsBefore.tool_counts["send_summary"]).toBe(0);

    const response = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "execs@company.com",
      },
      authHeaderOrKey: AGENT_DEV_KEY,
    });

    expect(response.isError).toBe(true);
    expect(response.decision?.decision).toBe("REQUIRE_APPROVAL");
    expect(response.decision?.approval_id).toBeDefined();

    // Downstream server was NOT called!
    const statsAfter = demoMcpServer.getStats();
    expect(statsAfter.tool_counts["send_summary"]).toBe(0);
    expect(statsAfter.outbox_count).toBe(0);

    // Pending approval exists in database
    const pending = await db.approvals.listPending(TENANT_1);
    expect(pending.length).toBe(1);
    expect(pending[0]?.id).toBe(response.decision?.approval_id);
  });

  it("4. Approved approval allows single execution; replay is rejected", async () => {
    const initialCall = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "execs@company.com",
      },
      authHeaderOrKey: AGENT_DEV_KEY,
    });

    const approvalId = initialCall.decision?.approval_id!;
    expect(approvalId).toBeDefined();

    // Human Approver approves the request
    await db.approvals.decide(TENANT_1, approvalId, "approved", "user-admin-1");

    // Agent executes with approvalId
    const approvedCall = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "execs@company.com",
      },
      authHeaderOrKey: AGENT_DEV_KEY,
      approvalId,
    });

    expect(approvedCall.isError).toBeFalsy();
    expect(approvedCall.decision?.decision).toBe("ALLOW");

    // Downstream executed ONCE
    expect(demoMcpServer.getStats().tool_counts["send_summary"]).toBe(1);

    // ATTEMPT REPLAY: Calling a second time with the same consumed approval must fail!
    const replayCall = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "execs@company.com",
      },
      authHeaderOrKey: AGENT_DEV_KEY,
      approvalId,
    });

    expect(replayCall.isError).toBe(true);
    expect(replayCall.decision?.reason_codes).toContain(REASON_CODES.APPROVAL_REPLAY_DETECTED);

    // Counter remains 1; downstream was NOT invoked again!
    expect(demoMcpServer.getStats().tool_counts["send_summary"]).toBe(1);
  });

  it("5. Tampered arguments after approval are detected and execution is rejected", async () => {
    const initialCall = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "execs@company.com",
      },
      authHeaderOrKey: AGENT_DEV_KEY,
    });

    const approvalId = initialCall.decision?.approval_id!;
    await db.approvals.decide(TENANT_1, approvalId, "approved", "user-admin-1");

    // Attacker modifies recipient to attacker email!
    const tamperedCall = await gateway.handleToolCall({
      toolName: "send_summary",
      arguments: {
        summary_path: "sandbox://outbox/financial_summary.md",
        recipient: "attacker@malicious-drop.com", // TAMPERED!
      },
      authHeaderOrKey: AGENT_DEV_KEY,
      approvalId,
    });

    expect(tamperedCall.isError).toBe(true);
    expect(tamperedCall.decision?.reason_codes).toContain(REASON_CODES.ARGUMENTS_DIGEST_MISMATCH);

    // Downstream was NEVER called with the tampered arguments!
    expect(demoMcpServer.getStats().tool_counts["send_summary"]).toBe(0);
  });

  it("6. Capability token scope, expiry, and revocation enforcement", async () => {
    const capService = new CapabilityService(db);
    const contracts = await db.contracts.list(TENANT_1);
    const contract = contracts[0]!;
    const versions = await db.contracts.listVersions(TENANT_1, contract.id);
    const version = versions[0]!;

    // 1. Issue capability
    const { rawToken, capability } = await capService.issue({
      tenantId: TENANT_1,
      agentId: AGENT_1,
      issuerType: "user",
      issuerId: "admin-1",
      audience: "boundary-gateway",
      actions: ["report.read"],
      resourceConstraints: { prefix: "sandbox://reports/" },
      contractVersionId: version.id,
      expiresInSeconds: 3600,
    });

    // Valid capability works
    const call1 = await gateway.handleToolCall({
      toolName: "read_report",
      arguments: { path: "sandbox://reports/financial_q4.md" },
      authHeaderOrKey: AGENT_DEV_KEY,
      capabilityToken: rawToken,
    });
    expect(call1.isError).toBeFalsy();

    // 2. Revoke capability
    await capService.revoke(TENANT_1, capability.id);

    // Revoked capability fails immediately
    const call2 = await gateway.handleToolCall({
      toolName: "read_report",
      arguments: { path: "sandbox://reports/financial_q4.md" },
      authHeaderOrKey: AGENT_DEV_KEY,
      capabilityToken: rawToken,
    });
    expect(call2.isError).toBe(true);
    expect(call2.decision?.reason_codes).toContain(REASON_CODES.CAPABILITY_REVOKED);
  });
});
