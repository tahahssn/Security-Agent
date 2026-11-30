# API and Protocol Specification

**Status:** v1 contract baseline. Exact OpenAPI and MCP schemas are generated/maintained with implementation; do not silently drift.

## 1. MCP-facing behavior

BOUNDARY is an MCP server to the agent and an MCP client to configured downstream servers.

Supported operations in v1:
- `initialize`
- `tools/list` (filtered/mapped through registered downstream servers)
- `tools/call` (mandatory authorization pipeline)
- Notifications and lifecycle operations required by pinned MCP SDK

All tool calls pass through one execution service. No route may call a connector directly.

The gateway must preserve MCP protocol semantics while returning safe, stable errors. It must not leak downstream secrets or internal stack traces.

## 2. Control-plane REST API

Base path: `/v1`. JSON. All authenticated routes derive tenant and principal from auth context.

### Health
- `GET /health/live` — process liveness only.
- `GET /health/ready` — DB and PDP readiness; no secrets in output.

### Agents
- `POST /agents` — register agent.
- `GET /agents` — list tenant agents.
- `GET /agents/{agentId}` — retrieve.
- `PATCH /agents/{agentId}` — update metadata/status.
- `POST /agents/{agentId}/credentials/rotate` — rotate credential.

### MCP servers and tools
- `POST /mcp-servers` — register downstream server/connector.
- `GET /mcp-servers`
- `POST /mcp-servers/{serverId}/discover` — discover tools; require explicit admin action.
- `GET /mcp-servers/{serverId}/tools`
- `POST /mcp-servers/{serverId}/disable`

### Intent Contracts
- `POST /contracts` — create draft.
- `GET /contracts`
- `GET /contracts/{contractId}`
- `POST /contracts/{contractId}/versions` — create immutable version.
- `POST /contracts/{contractId}/versions/{version}/validate`
- `POST /contracts/{contractId}/versions/{version}/publish`
- `POST /contracts/{contractId}/revoke`

### Capabilities
- `POST /capabilities` — issue scoped capability after authorizing issuer.
- `GET /capabilities`
- `GET /capabilities/{capabilityId}`
- `POST /capabilities/{capabilityId}/revoke`
- `POST /capabilities/{capabilityId}/delegate` — create attenuated child grant.

Raw capability token is returned once at issuance and never returned by list/get APIs.

### Approvals
- `GET /approvals?status=pending`
- `GET /approvals/{approvalId}`
- `POST /approvals/{approvalId}/decision` — approve/reject; authenticated approver; idempotency key required.
- `POST /approvals/{approvalId}/cancel`

### Audit
- `GET /audit-events` — tenant-scoped, cursor pagination, filter by agent/action/decision/time.
- No update/delete endpoint.

### Policy evaluation (admin/test only)
- `POST /policy/simulate` — evaluate without executing; clearly marked simulation.
- Runtime authorization endpoint is internal and not exposed to untrusted agents.

## 3. Standard decision response

```json
{
  "decision": "DENY",
  "reason_codes": ["RESOURCE_OUTSIDE_CONTRACT"],
  "decision_id": "dec_01...",
  "correlation_id": "req_01...",
  "policy_version": 12,
  "evaluated_at": "2026-11-29T18:00:00Z",
  "execution_allowed": false
}
```

`decision` enum: `ALLOW`, `DENY`, `REQUIRE_APPROVAL`.

## 4. Standard error envelope

```json
{
  "error": {
    "code": "AUTHORIZATION_DENIED",
    "message": "The requested action is not permitted.",
    "correlation_id": "req_01..."
  }
}
```

Do not expose policy internals, secrets, connector credentials or stack traces to agents.

## 5. Stable reason codes

- `UNAUTHENTICATED`
- `AGENT_DISABLED`
- `UNKNOWN_TOOL`
- `TOOL_NOT_REGISTERED`
- `INVALID_ARGUMENTS`
- `CONTRACT_NOT_FOUND`
- `CONTRACT_EXPIRED`
- `CONTRACT_REVOKED`
- `NO_MATCHING_ALLOW_RULE`
- `EXPLICIT_DENY_RULE`
- `RESOURCE_OUTSIDE_CONTRACT`
- `CAPABILITY_MISSING`
- `CAPABILITY_EXPIRED`
- `CAPABILITY_REVOKED`
- `CAPABILITY_SCOPE_MISMATCH`
- `DELEGATION_SCOPE_ESCALATION`
- `APPROVAL_REQUIRED`
- `APPROVAL_EXPIRED`
- `APPROVAL_REPLAYED`
- `APPROVAL_ACTION_MISMATCH`
- `POLICY_ENGINE_UNAVAILABLE`
- `AUDIT_WRITE_FAILED`
- `RATE_LIMITED`
- `CONNECTOR_EXECUTION_FAILED`
- `EXECUTION_OUTCOME_UNKNOWN`

## 6. Idempotency

Side-effecting control-plane operations and approval decisions require `Idempotency-Key`. Runtime tool execution uses a generated or propagated idempotency key where downstream supports it. Store request hash and outcome; same key with different request body returns conflict.

## 7. MCP authorization

For HTTP-based MCP transport, implement the current MCP authorization specification and its discovery/resource metadata requirements. Do not invent a custom OAuth flow. For stdio, use local process credentials/configuration; HTTP OAuth requirements do not apply in the same way.

## 8. Versioning

- REST API prefix `/v1`.
- MCP protocol version negotiated according to SDK/spec.
- Contract schema has independent `schema_version`.
- Breaking API changes require `/v2` and migration notes.
