import {
  AuthorizationInput,
  AuthorizationInputSchema,
  Decision,
  DECISION_ENUM,
  DecisionSchema,
  REASON_CODES,
  ReasonCode,
} from "@boundary/contracts";
import { z } from "zod";

export interface OpaClientOptions {
  opaUrl: string;
  decisionPath?: string;
  timeoutMs?: number;
}

export interface OpaResponseData {
  decision: Decision;
  reason_codes: string[];
  execution_allowed: boolean;
}

const OpaEnvelopeSchema = z.object({
  result: z.object({
    decision: z.enum(["ALLOW", "DENY", "REQUIRE_APPROVAL"]),
    reason_codes: z.array(z.string()),
    execution_allowed: z.boolean(),
  }),
});

export class OpaClient {
  private readonly opaUrl: string;
  private readonly decisionPath: string;
  private readonly timeoutMs: number;

  constructor(options: OpaClientOptions) {
    this.opaUrl = options.opaUrl.replace(/\/$/, "");
    this.decisionPath = options.decisionPath ?? "/v1/data/boundary/authz/decision";
    this.timeoutMs = options.timeoutMs ?? 1000;
  }

  public async evaluate(inputRaw: unknown): Promise<OpaResponseData> {
    // 1. Strict input validation before sending to OPA
    const parsedInput = AuthorizationInputSchema.safeParse(inputRaw);
    if (!parsedInput.success) {
      return {
        decision: DECISION_ENUM.DENY,
        reason_codes: [REASON_CODES.INVALID_ARGUMENTS],
        execution_allowed: false,
      };
    }

    const targetUrl = `${this.opaUrl}${this.decisionPath}`;

    try {
      const response = await fetch(targetUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ input: parsedInput.data }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (!response.ok) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.OPA_MALFORMED_OUTPUT],
          execution_allowed: false,
        };
      }

      const bodyText = await response.text();
      let bodyJson: unknown;
      try {
        bodyJson = JSON.parse(bodyText);
      } catch {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.OPA_MALFORMED_OUTPUT],
          execution_allowed: false,
        };
      }

      const parsedEnvelope = OpaEnvelopeSchema.safeParse(bodyJson);
      if (!parsedEnvelope.success) {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.OPA_MALFORMED_OUTPUT],
          execution_allowed: false,
        };
      }

      return parsedEnvelope.data.result;
    } catch (err: any) {
      if (err?.name === "TimeoutError" || err?.name === "AbortError") {
        return {
          decision: DECISION_ENUM.DENY,
          reason_codes: [REASON_CODES.OPA_TIMEOUT],
          execution_allowed: false,
        };
      }
      return {
        decision: DECISION_ENUM.DENY,
        reason_codes: [REASON_CODES.OPA_UNAVAILABLE],
        execution_allowed: false,
      };
    }
  }
}
