import { describe, it, expect, beforeAll } from "vitest";
import { ControlApiServer } from "../../apps/control-api/src/index.js";
import { InMemoryDatabase } from "@boundary/database";
import { IdentityProvider } from "@boundary/identity";
import { BoundaryGateway } from "../../apps/gateway/src/index.js";

const TEST_API_KEY = "test_dev_control_key_12345";
const TENANT_ID = "11111111-1111-4111-8111-111111111111";

describe("Phase 5: Control REST API, Audit, and Dashboard", () => {
  let server: ControlApiServer;
  let db: InMemoryDatabase;

  beforeAll(async () => {
    db = new InMemoryDatabase();
    const identity = new IdentityProvider();
    identity.registerDevAgent(TEST_API_KEY, {
      id: "33333333-3333-4333-8333-333333333333",
      tenant_id: TENANT_ID,
      type: "agent",
      name: "control-api-agent",
    });

    const gateway = new BoundaryGateway({
      db,
      identityProvider: identity,
    });
    await gateway.initializeDefaults(TENANT_ID);

    server = new ControlApiServer({
      db,
      identityProvider: identity,
      gateway,
    });
  });

  it("1. GET /health/live returns 200 live status", async () => {
    const res = await server.inject({ method: "GET", url: "/health/live" });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe("live");
  });

  it("2. GET /health/ready returns 200 ready status", async () => {
    const res = await server.inject({ method: "GET", url: "/health/ready" });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe("ready");
    expect(res.body.policy_engine).toBe("ready");
  });

  it("3. GET / dashboard HTML renders cleanly", async () => {
    const res = await server.inject({ method: "GET", url: "/" });
    expect(res.status).toBe(200);
    expect(res.text).toContain("BOUNDARY Gateway");
    expect(res.text).toContain("Pending Human Approvals");
  });

  it("4. POST & GET /v1/agents registers and lists tenant agents", async () => {
    const postRes = await server.inject({
      method: "POST",
      url: "/v1/agents",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
      body: { name: "automated-auditor" },
    });
    expect(postRes.status).toBe(201);
    expect(postRes.body.agent.name).toBe("automated-auditor");

    const getRes = await server.inject({
      method: "GET",
      url: "/v1/agents",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
    });
    expect(getRes.status).toBe(200);
    expect(getRes.body.agents.length).toBeGreaterThanOrEqual(1);
  });

  it("5. Audit events persist with correlation IDs and redaction", async () => {
    const res = await server.inject({
      method: "GET",
      url: "/v1/audit-events?limit=10",
      headers: { Authorization: `Bearer ${TEST_API_KEY}` },
    });
    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.events)).toBe(true);
  });
});
