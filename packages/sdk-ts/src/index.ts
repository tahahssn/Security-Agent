import {
  GatewayToolCallParams,
  GatewayToolCallResponse,
} from "../../../apps/gateway/src/index.js";

export interface BoundaryClientOptions {
  controlApiUrl: string;
  apiKey?: string;
}

export class BoundaryClient {
  private readonly controlApiUrl: string;
  private readonly apiKey?: string;

  constructor(options: BoundaryClientOptions) {
    this.controlApiUrl = options.controlApiUrl.replace(/\/$/, "");
    this.apiKey = options.apiKey;
  }

  public async listTools(): Promise<any> {
    const res = await fetch(`${this.controlApiUrl}/v1/gateway/tools`, {
      headers: this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {},
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}: Failed to list tools`);
    return res.json();
  }

  public async callTool(params: GatewayToolCallParams): Promise<GatewayToolCallResponse> {
    const res = await fetch(`${this.controlApiUrl}/v1/gateway/call`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
      },
      body: JSON.stringify(params),
    });
    return res.json() as Promise<GatewayToolCallResponse>;
  }

  public async getHealth(): Promise<any> {
    const res = await fetch(`${this.controlApiUrl}/health/ready`);
    return res.json();
  }
}
