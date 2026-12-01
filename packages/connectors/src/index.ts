import {
  McpServer,
  McpTool,
  sha256Hex,
  canonicalJsonStringify,
} from "@boundary/contracts";
import crypto from "node:crypto";
import { SyntheticMcpServer, demoMcpServer } from "../../../apps/demo-mcp-server/src/index.js";

export interface DownstreamConnector {
  discoverTools(): Promise<McpTool[]>;
  executeTool(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }>;
}

export class SyntheticConnector implements DownstreamConnector {
  private readonly serverId: string;
  private readonly tenantId: string;
  private readonly server: SyntheticMcpServer;

  constructor(serverId: string, tenantId: string, server: SyntheticMcpServer = demoMcpServer) {
    this.serverId = serverId;
    this.tenantId = tenantId;
    this.server = server;
  }

  public async discoverTools(): Promise<McpTool[]> {
    const rawTools = this.server.getToolDefinitions();
    const discoveredAt = new Date().toISOString();

    return rawTools.map((t) => {
      const schemaHash = sha256Hex(canonicalJsonStringify(t.inputSchema));
      return {
        id: crypto.randomUUID(),
        tenant_id: this.tenantId,
        server_id: this.serverId,
        tool_name: t.name,
        schema_json: t.inputSchema as Record<string, unknown>,
        schema_hash: schemaHash,
        action_key: t.action_key,
        resource_mapping_key: t.resource_param,
        enabled: true,
        discovered_at: discoveredAt,
      };
    });
  }

  public async executeTool(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }> {
    return this.server.executeTool(toolName, args);
  }
}

export class HttpDownstreamConnector implements DownstreamConnector {
  private readonly serverId: string;
  private readonly tenantId: string;
  private readonly baseUrl: string;

  constructor(serverId: string, tenantId: string, baseUrl: string) {
    this.serverId = serverId;
    this.tenantId = tenantId;
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  public async discoverTools(): Promise<McpTool[]> {
    const resp = await fetch(`${this.baseUrl}/tools`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) {
      throw new Error(`Downstream tool discovery failed: HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as {
      tools: Array<{
        name: string;
        inputSchema: Record<string, unknown>;
        action_key: string;
        resource_param: string;
      }>;
    };
    const discoveredAt = new Date().toISOString();
    return data.tools.map((t) => ({
      id: crypto.randomUUID(),
      tenant_id: this.tenantId,
      server_id: this.serverId,
      tool_name: t.name,
      schema_json: t.inputSchema,
      schema_hash: sha256Hex(canonicalJsonStringify(t.inputSchema)),
      action_key: t.action_key,
      resource_mapping_key: t.resource_param,
      enabled: true,
      discovered_at: discoveredAt,
    }));
  }

  public async executeTool(
    toolName: string,
    args: Record<string, unknown>
  ): Promise<{ content: Array<{ type: string; text: string }>; isError?: boolean }> {
    const resp = await fetch(`${this.baseUrl}/execute`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: toolName, arguments: args }),
      signal: AbortSignal.timeout(5000),
    });
    const body = (await resp.json()) as {
      content?: Array<{ type: string; text: string }>;
      isError?: boolean;
    };
    return {
      content: body.content ?? [{ type: "text", text: JSON.stringify(body) }],
      isError: body.isError ?? !resp.ok,
    };
  }
}

export class ConnectorRegistry {
  private servers: Map<string, McpServer> = new Map();
  private tools: Map<string, McpTool> = new Map(); // key: `${serverId}:${toolName}`
  private connectors: Map<string, DownstreamConnector> = new Map();

  public registerServer(server: McpServer, connector: DownstreamConnector): void {
    this.servers.set(server.id, server);
    this.connectors.set(server.id, connector);
  }

  public getServer(serverId: string): McpServer | undefined {
    return this.servers.get(serverId);
  }

  public async discoverAndRegisterTools(serverId: string): Promise<McpTool[]> {
    const connector = this.connectors.get(serverId);
    if (!connector) {
      throw new Error(`No connector registered for server: ${serverId}`);
    }

    const discoveredTools = await connector.discoverTools();
    for (const tool of discoveredTools) {
      const key = `${serverId}:${tool.tool_name}`;
      // Verify untrusted schema drift if already exists
      const existing = this.tools.get(key);
      if (existing && existing.schema_hash !== tool.schema_hash) {
        // Schema changed! Retain disabled status until reviewed
        tool.enabled = false;
      }
      this.tools.set(key, tool);
    }
    return discoveredTools;
  }

  public getTool(serverId: string, toolName: string): McpTool | undefined {
    return this.tools.get(`${serverId}:${toolName}`);
  }

  public listTools(tenantId?: string): McpTool[] {
    const all = Array.from(this.tools.values());
    if (!tenantId) return all;
    return all.filter((t) => t.tenant_id === tenantId);
  }

  public setTool(serverId: string, tool: McpTool): void {
    this.tools.set(`${serverId}:${tool.tool_name}`, tool);
  }

  public setToolEnabled(serverId: string, toolName: string, enabled: boolean): void {
    const tool = this.getTool(serverId, toolName);
    if (tool) {
      tool.enabled = enabled;
    }
  }

  public getConnector(serverId: string): DownstreamConnector | undefined {
    return this.connectors.get(serverId);
  }
}

export const defaultConnectorRegistry = new ConnectorRegistry();
