import {
  AuthorizationInput,
  AuthorizationDecision,
  AuthorizationDecisionSchema,
  DECISION_ENUM,
  Decision,
  REASON_CODES,
  hashInput,
} from "@boundary/contracts";
import crypto from "node:crypto";
import { OpaClient, OpaResponseData } from "./opa-client.js";
import { evaluateRegoDeterministic, EvaluatorResult } from "./rego-evaluator.js";

export * from "./opa-client.js";
export * from "./rego-evaluator.js";

export interface PolicyEngineOptions {
  opaClient?: OpaClient;
  preferOpa?: boolean;
  failClosedOnOpaFailure?: boolean;
}

export class PolicyEngine {
  private readonly opaClient?: OpaClient;
  private readonly preferOpa: boolean;
  private readonly failClosedOnOpaFailure: boolean;

  constructor(options: PolicyEngineOptions = {}) {
    this.opaClient = options.opaClient;
    this.preferOpa = options.preferOpa ?? false;
    this.failClosedOnOpaFailure = options.failClosedOnOpaFailure ?? false;
  }

  public async evaluate(input: AuthorizationInput): Promise<AuthorizationDecision> {
    const startTime = Date.now();
    const inputDigest = hashInput(input);
    let pdpResult: EvaluatorResult;

    if (this.preferOpa && this.opaClient) {
      const opaResp = await this.opaClient.evaluate(input);
      if (
        opaResp.reason_codes.includes(REASON_CODES.OPA_UNAVAILABLE) ||
        opaResp.reason_codes.includes(REASON_CODES.OPA_TIMEOUT) ||
        opaResp.reason_codes.includes(REASON_CODES.OPA_MALFORMED_OUTPUT)
      ) {
        if (this.failClosedOnOpaFailure) {
          pdpResult = opaResp;
        } else {
          // If failClosedOnOpaFailure is false, fall back to in-process deterministic evaluator
          pdpResult = evaluateRegoDeterministic(input);
        }
      } else {
        pdpResult = opaResp;
      }
    } else {
      pdpResult = evaluateRegoDeterministic(input);
    }

    const latencyMs = Date.now() - startTime;

    const decisionRecord: AuthorizationDecision = {
      id: crypto.randomUUID(),
      tenant_id: input.identity.tenant_id,
      correlation_id: input.context.correlation_id,
      agent_id: input.identity.agent_id,
      tool_id: crypto.randomUUID(), // Populated by caller or generated
      action_key: input.action,
      resource_ref: input.resource,
      decision: pdpResult.decision,
      reason_codes: pdpResult.reason_codes,
      contract_version_id: input.contract.contract_id,
      capability_id: input.capability?.id,
      input_digest: inputDigest,
      pdp_latency_ms: latencyMs,
      execution_allowed: pdpResult.execution_allowed,
      evaluated_at: new Date().toISOString(),
    };

    return decisionRecord;
  }
}
