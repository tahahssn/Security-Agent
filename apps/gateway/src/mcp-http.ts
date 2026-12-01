import http from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { REASON_CODES } from "@boundary/contracts";
import type { BoundaryGateway } from "./index.js";
import type { IdentityProvider } from "@boundary/identity";

function extractHeader(
  headers: http.IncomingHttpHeaders,
  name: string
): string | undefined {
  const val = headers[name.toLowerCase()];
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val[0];
  return undefined;
}

/**
 * Handles incoming MCP Streamable HTTP requests (/mcp) and enforces
 * explicit authentication before delegating tools/list and tools/call
 * through BoundaryGateway's deterministic PEP pipeline.
 */
export async function handleMcpHttpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  gateway: BoundaryGateway,
  identityProvider: IdentityProvider
): Promise<void> {
  const authHeader =
    extractHeader(req.headers, "authorization") ??
    extractHeader(req.headers, "x-boundary-api-key");

  // Strict fail-closed authentication: never fall back to dev key on /mcp
  const auth = identityProvider.authenticate(authHeader);
  if (!auth.authenticated || !auth.principal) {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        jsonrpc: "2.0",
        error: {
          code: -32001,
          message: `BOUNDARY Unauthorized (${REASON_CODES.UNAUTHENTICATED}): ${auth.error ?? "Missing or invalid bearer credentials."}`,
        },
        id: null,
      })
    );
    return;
  }

  const capabilityToken = extractHeader(req.headers, "x-boundary-capability");
  const headerApprovalId = extractHeader(req.headers, "x-boundary-approval-id");
  const correlationId = extractHeader(req.headers, "x-correlation-id");

  const mcpServer = new Server(
    {
      name: "boundary-mcp-gateway",
      version: "0.1.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  mcpServer.setRequestHandler(ListToolsRequestSchema, async () => {
    const result = await gateway.listTools(authHeader);
    return {
      tools: result.tools,
    };
  });

  mcpServer.setRequestHandler(CallToolRequestSchema, async (request) => {
    const rawArgs = (request.params.arguments ?? {}) as Record<string, unknown>;
    const meta = (request.params._meta ?? {}) as Record<string, unknown>;
    const approvalId =
      headerApprovalId ??
      (typeof meta["approval_id"] === "string" ? meta["approval_id"] : undefined) ??
      (typeof rawArgs["approval_id"] === "string" ? rawArgs["approval_id"] : undefined);

    const sanitizedArgs = { ...rawArgs };
    delete sanitizedArgs["approval_id"];

    const gwRes = await gateway.handleToolCall({
      toolName: request.params.name,
      arguments: sanitizedArgs,
      authHeaderOrKey: authHeader,
      capabilityToken,
      approvalId,
      correlationId,
    });

    return {
      content: gwRes.content.map((c) => ({
        type: "text" as const,
        text: c.text,
      })),
      isError: gwRes.isError ?? false,
      _meta: gwRes.decision ? { boundary_decision: gwRes.decision } : undefined,
    };
  });

  // In-process inject() path uses WebStandardStreamableHTTPServerTransport directly
  const injectedWebReq = (req as { _webRequest?: Request })._webRequest;
  if (injectedWebReq) {
    const webTransport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    res.on("close", () => {
      webTransport.close().catch(() => {});
      mcpServer.close().catch(() => {});
    });
    await mcpServer.connect(webTransport);
    const webResp = await webTransport.handleRequest(injectedWebReq);
    const outHeaders: Record<string, string> = {};
    webResp.headers.forEach((v, k) => {
      outHeaders[k] = v;
    });
    res.writeHead(webResp.status, outHeaders);
    const buf = Buffer.from(await webResp.arrayBuffer());
    res.end(buf);
    return;
  }

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });

  res.on("close", () => {
    transport.close().catch(() => {});
    mcpServer.close().catch(() => {});
  });

  await mcpServer.connect(transport);
  await transport.handleRequest(req, res);
}
