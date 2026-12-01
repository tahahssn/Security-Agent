import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  AuthorizationInput,
  DECISION_ENUM,
  REASON_CODES,
} from "@boundary/contracts";
import { evaluateRegoDeterministic } from "./rego-evaluator.js";
import { OpaClient } from "./opa-client.js";
import { PolicyEngine } from "./index.js";

const TENANT_A = "11111111-1111-4111-8111-111111111111";
const TENANT_B = "22222222-2222-4222-8222-222222222222";
const AGENT_1 = "33333333-3333-4333-8333-333333333333";
const AGENT_2 = "44444444-4444-4444-8444-444444444444";
const CONTRACT_ID = "55555555-5555-4555-8555-555555555555";
const CORRELATION_ID = "66666666-6666-4666-8666-666666666666";

function createBaseInput(overrides: Partial<AuthorizationInput> = {}): AuthorizationInput {
  return {
    action: "report.read",
    resource: "sandbox://reports/quarterly.pdf",
    identity: {
      tenant_id: TENANT_A,
      agent_id: AGENT_1,
      principal_id: AGENT_1,
      principal_type: "agent",
    },
    context: {
      correlation_id: CORRELATION_ID,
      environment: "sandbox",
      caller_type: "agent",
      timestamp: "2026-11-30T10:00:00.000Z",
    },
    contract: {
      contract_id: CONTRACT_ID,
      version: 1,
      tenant_id: TENANT_A,
      agent_id: AGENT_1,
      status: "active",
      expires_at: "2026-12-31T23:59:59.000Z",
      rules: [
        {
          effect: "allow",
          action: "report.read",
          resource: "sandbox://reports/*",
        },
        {
          effect: "require_approval",
          action: "summary.send",
          resource: "sandbox://outbox/*",
        },
        {
          effect: "deny",
          action: "report.exfiltrate",
          resource: "*",
        },
      ],
    },
    ...overrides,
  };
}

describe("Phase 1: Deterministic Policy Evaluation (Rego reference)", () => {
  it("1. Explicit allow: matches allow rule within tenant and scope", () => {
    const input = createBaseInput();
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.ALLOW);
    expect(result.execution_allowed).toBe(true);
    expect(result.reason_codes).toContain(REASON_CODES.MATCHED_ALLOW_RULE);
  });

  it("2. Explicit deny: matches deny rule and denies", () => {
    const input = createBaseInput({
      action: "report.exfiltrate",
      resource: "sandbox://reports/quarterly.pdf",
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.EXPLICIT_DENY_RULE);
  });

  it("3. Deny overriding allow: deny rule takes precedence even if allow rule matches", () => {
    const input = createBaseInput({
      action: "report.special",
      resource: "sandbox://reports/secret.pdf",
      contract: {
        contract_id: CONTRACT_ID,
        version: 1,
        tenant_id: TENANT_A,
        agent_id: AGENT_1,
        status: "active",
        expires_at: "2026-12-31T23:59:59.000Z",
        rules: [
          { effect: "allow", action: "report.special", resource: "*" },
          { effect: "deny", action: "report.special", resource: "sandbox://reports/secret.pdf" },
        ],
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.EXPLICIT_DENY_RULE);
  });

  it("4. Default deny: no rule matches unknown action", () => {
    const input = createBaseInput({
      action: "unknown.action.xyz",
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.NO_MATCHING_ALLOW_RULE);
  });

  it("5. Unknown resource: action matches but resource is outside contract scope", () => {
    const input = createBaseInput({
      action: "report.read",
      resource: "sandbox://restricted/admin_passwords.txt",
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.NO_MATCHING_ALLOW_RULE);
  });

  it("6. Wrong principal: agent_id in identity does not match contract agent_id", () => {
    const input = createBaseInput({
      identity: {
        tenant_id: TENANT_A,
        agent_id: AGENT_2,
        principal_id: AGENT_2,
        principal_type: "agent",
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.PRINCIPAL_MISMATCH);
  });

  it("7. Wrong tenant: tenant_id in identity does not match contract tenant_id", () => {
    const input = createBaseInput({
      identity: {
        tenant_id: TENANT_B,
        agent_id: AGENT_1,
        principal_id: AGENT_1,
        principal_type: "agent",
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.TENANT_MISMATCH);
  });

  it("8. Expired contract: current time is after contract expiry", () => {
    const input = createBaseInput({
      context: {
        correlation_id: CORRELATION_ID,
        environment: "sandbox",
        caller_type: "agent",
        timestamp: "2027-01-01T00:00:00.000Z",
      },
      contract: {
        contract_id: CONTRACT_ID,
        version: 1,
        tenant_id: TENANT_A,
        agent_id: AGENT_1,
        status: "active",
        expires_at: "2026-12-31T23:59:59.000Z",
        rules: [{ effect: "allow", action: "*", resource: "*" }],
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.CONTRACT_EXPIRED);
  });

  it("9. REQUIRE_APPROVAL: action requires human sign-off before execution", () => {
    const input = createBaseInput({
      action: "summary.send",
      resource: "sandbox://outbox/external_summary.txt",
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.REQUIRE_APPROVAL);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.REQUIRE_APPROVAL_RULE);
  });

  it("9b. Recipient condition: denies unauthorized recipient before requiring approval", () => {
    const input = createBaseInput({
      action: "summary.send",
      resource: "sandbox://outbox/q4_summary.md",
      arguments: {
        summary_path: "sandbox://outbox/q4_summary.md",
        recipient: "leaks@unauthorized-drop.attacker.com",
      },
      contract: {
        contract_id: CONTRACT_ID,
        version: 1,
        tenant_id: TENANT_A,
        agent_id: AGENT_1,
        status: "active",
        expires_at: "2026-12-31T23:59:59.000Z",
        rules: [
          {
            effect: "require_approval",
            action: "summary.send",
            resource: "sandbox://outbox/*",
            conditions: {
              allowed_recipients: ["execs@authorized-company.com", "*@authorized-company.com"],
            },
          },
        ],
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.RECIPIENT_NOT_ALLOWED);
  });

  it("9c. Output location condition: denies summary creation outside approved outbox prefix", () => {
    const input = createBaseInput({
      action: "summary.create",
      resource: "sandbox://reports/financial_q4.md",
      arguments: {
        source_path: "sandbox://reports/financial_q4.md",
        output_path: "sandbox://public/leaked.md",
      },
      contract: {
        contract_id: CONTRACT_ID,
        version: 1,
        tenant_id: TENANT_A,
        agent_id: AGENT_1,
        status: "active",
        expires_at: "2026-12-31T23:59:59.000Z",
        rules: [
          {
            effect: "allow",
            action: "summary.create",
            resource: "sandbox://reports/*",
            conditions: {
              output_prefix: "sandbox://outbox/",
            },
          },
        ],
      },
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.OUTPUT_LOCATION_NOT_ALLOWED);
  });

  it("9d. Path traversal: denies resources containing '..'", () => {
    const input = createBaseInput({
      action: "report.read",
      resource: "sandbox://reports/../../etc/passwd",
    });
    const result = evaluateRegoDeterministic(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.NO_MATCHING_ALLOW_RULE);
  });
});

describe("Phase 1: OPA Client Fail-Closed Behavior", () => {
  it("10. Malformed policy response: returns DENY with OPA_MALFORMED_OUTPUT", async () => {
    const opaClient = new OpaClient({ opaUrl: "http://127.0.0.1:8181" });
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("invalid-json{{{", { status: 200 })
    );

    const input = createBaseInput();
    const result = await opaClient.evaluate(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.OPA_MALFORMED_OUTPUT);
  });

  it("11. OPA timeout: returns DENY with OPA_TIMEOUT", async () => {
    const opaClient = new OpaClient({ opaUrl: "http://127.0.0.1:8181", timeoutMs: 50 });
    const abortErr = new Error("The operation was aborted");
    abortErr.name = "TimeoutError";
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(abortErr);

    const input = createBaseInput();
    const result = await opaClient.evaluate(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.OPA_TIMEOUT);
  });

  it("12. OPA unavailable: returns DENY with OPA_UNAVAILABLE", async () => {
    const opaClient = new OpaClient({ opaUrl: "http://127.0.0.1:8181" });
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("fetch failed: ECONNREFUSED"));

    const input = createBaseInput();
    const result = await opaClient.evaluate(input);
    expect(result.decision).toBe(DECISION_ENUM.DENY);
    expect(result.execution_allowed).toBe(false);
    expect(result.reason_codes).toContain(REASON_CODES.OPA_UNAVAILABLE);
  });

  it("13. PolicyEngine evaluates input and produces complete AuthorizationDecision record", async () => {
    const engine = new PolicyEngine();
    const input = createBaseInput();
    const decision = await engine.evaluate(input);

    expect(decision.decision).toBe(DECISION_ENUM.ALLOW);
    expect(decision.execution_allowed).toBe(true);
    expect(decision.correlation_id).toBe(CORRELATION_ID);
    expect(decision.tenant_id).toBe(TENANT_A);
    expect(decision.agent_id).toBe(AGENT_1);
    expect(decision.input_digest).toBeDefined();
    expect(decision.pdp_latency_ms).toBeGreaterThanOrEqual(0);
  });
});
