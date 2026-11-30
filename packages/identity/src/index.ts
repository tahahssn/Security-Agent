import { Principal, REASON_CODES } from "@boundary/contracts";
import { Config, loadConfig } from "@boundary/config";
import crypto from "node:crypto";

export interface AuthenticationResult {
  authenticated: boolean;
  principal?: Principal;
  error?: string;
  reasonCode?: string;
}

export class IdentityProvider {
  private readonly config: Config;
  private readonly devAgentMap: Map<string, Principal> = new Map();

  constructor(config: Config = loadConfig()) {
    this.config = config;
  }

  public registerDevAgent(key: string, principal: Principal): void {
    this.devAgentMap.set(key, principal);
  }

  /**
   * Resolves caller identity strictly from authenticated credentials.
   * Caller-supplied tenant_id or user_id in tool arguments are NEVER trusted.
   */
  public authenticate(authHeaderOrKey?: string): AuthenticationResult {
    if (!authHeaderOrKey) {
      return {
        authenticated: false,
        error: "Missing authorization credentials.",
        reasonCode: REASON_CODES.UNAUTHENTICATED,
      };
    }

    const token = authHeaderOrKey.startsWith("Bearer ")
      ? authHeaderOrKey.slice(7).trim()
      : authHeaderOrKey.trim();

    // Check development agent registry
    const mapped = this.devAgentMap.get(token);
    if (mapped) {
      if (this.config.NODE_ENV === "production") {
        return {
          authenticated: false,
          error: "Development credentials are strictly prohibited in production mode.",
          reasonCode: REASON_CODES.UNAUTHENTICATED,
        };
      }
      return {
        authenticated: true,
        principal: mapped,
      };
    }

    // Check default dev key
    if (token === this.config.BOUNDARY_DEV_API_KEY) {
      if (this.config.NODE_ENV === "production") {
        return {
          authenticated: false,
          error: "Development API key is strictly prohibited in production mode.",
          reasonCode: REASON_CODES.UNAUTHENTICATED,
        };
      }

      // Default development principal
      return {
        authenticated: true,
        principal: {
          id: "33333333-3333-4333-8333-333333333333",
          tenant_id: "11111111-1111-4111-8111-111111111111",
          type: "agent",
          name: "default-dev-agent",
        },
      };
    }

    return {
      authenticated: false,
      error: "Invalid authorization credentials.",
      reasonCode: REASON_CODES.UNAUTHENTICATED,
    };
  }
}

export const defaultIdentityProvider = new IdentityProvider();
