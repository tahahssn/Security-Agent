import { describe, it, expect, beforeEach } from "vitest";
import { demoMcpServer, SyntheticMcpServer } from "../../../apps/demo-mcp-server/src/index.js";
import { SyntheticConnector, ConnectorRegistry } from "./index.js";

const TENANT_ID = "11111111-1111-4111-8111-111111111111";
const SERVER_ID = "22222222-2222-4222-8222-222222222222";

describe("Phase 2: Protected Synthetic MCP Server and Connectors", () => {
  let server: SyntheticMcpServer;
  let connector: SyntheticConnector;
  let registry: ConnectorRegistry;

  beforeEach(() => {
    server = new SyntheticMcpServer();
    connector = new SyntheticConnector(SERVER_ID, TENANT_ID, server);
    registry = new ConnectorRegistry();
  });

  it("1. Tool discovery exposes exact 3 tools and increments discovery count", async () => {
    registry.registerServer(
      {
        id: SERVER_ID,
        tenant_id: TENANT_ID,
        name: "demo-sandbox",
        transport: "stdio",
        status: "active",
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
      connector
    );

    const tools = await registry.discoverAndRegisterTools(SERVER_ID);
    expect(tools.length).toBe(3);
    expect(tools.map((t) => t.tool_name).sort()).toEqual(
      ["create_summary", "read_report", "send_summary"].sort()
    );

    const stats = server.getStats();
    expect(stats.discovery_count).toBe(1);
    expect(stats.total_invocations).toBe(0);
  });

  it("2. read_report executes on existing synthetic document and records invocation", async () => {
    const res = await server.executeTool("read_report", {
      path: "sandbox://reports/financial_q4.md",
    });

    expect(res.isError).toBeFalsy();
    expect(res.content[0]?.text).toContain("Q4 2026 Financial Executive Summary");

    const stats = server.getStats();
    expect(stats.total_invocations).toBe(1);
    expect(stats.tool_counts["read_report"]).toBe(1);

    const history = server.getExecutionHistory();
    expect(history.length).toBe(1);
    expect(history[0]?.tool_name).toBe("read_report");
    expect(history[0]?.success).toBe(true);
  });

  it("3. send_summary records message in simulated sandbox outbox (not real email)", async () => {
    const res = await server.executeTool("send_summary", {
      summary_path: "sandbox://outbox/summary_test.md",
      recipient: "executives@company.com",
    });

    expect(res.isError).toBeFalsy();
    expect(res.content[0]?.text).toContain("recorded_in_simulated_outbox");

    const stats = server.getStats();
    expect(stats.total_invocations).toBe(1);
    expect(stats.tool_counts["send_summary"]).toBe(1);
    expect(stats.outbox_count).toBe(1);

    const outbox = server.getOutbox();
    expect(outbox.length).toBe(1);
    expect(outbox[0]?.recipient).toBe("executives@company.com");
  });

  it("4. Unknown tool execution records failed invocation and does not crash", async () => {
    const res = await server.executeTool("unauthorized_exfiltration_tool", {
      data: "secret",
    });

    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain("Unknown downstream tool");

    const stats = server.getStats();
    expect(stats.total_invocations).toBe(0); // Valid tools counter not incremented
  });
});
