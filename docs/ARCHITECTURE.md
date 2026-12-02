# Technical Architecture

**Status:** Baseline v1.0  
**Architecture style:** Modular monolith + isolated policy decision process; control plane and runtime plane are logically separated.

## 1. System context

```text
User / Organization Admin
        |
        v
BOUNDARY Control API + Approval UI
        |                 |
        v                 v
 Postgres             Policy Store
        |
        v
Agent Runtime (MCP Client)
        |
        | MCP over supported transport
        v
BOUNDARY Gateway (Policy Enforcement Point)
        |       |           |
        |       |           +--> Audit writer
        |       +--------------> OPA Policy Decision Point
        |
        +--> Downstream MCP Client / Connector
                    |
                    v
             Protected MCP Servers / Tools
```

The agent must connect to BOUNDARY rather than directly to the protected downstream servers. Downstream credentials are held only by BOUNDARY. Network and credential controls must prevent an equivalent bypass.

### End-to-End Report Guardian + BOUNDARY Flow

```mermaid
flowchart LR
    U["User / Prompt"] --> AC["Amazon Bedrock AgentCore Managed Harness<br/>(Report Guardian + Bedrock FM)"]
    AC -- "Authenticated MCP (/mcp)<br/>Bearer Token + Optional Approval / Capability" --> GW["BOUNDARY MCP Gateway (PEP)"]
    GW --> IC["Intent Contract &amp; Capability Validation"]
    IC --> OPA["OPA / Rego Policy Evaluation (PDP)<br/>(policies/boundary.rego)"]
    OPA -- "DENY" --> AUD["PostgreSQL Audit &amp; Decision Store"]
    OPA -- "REQUIRE_APPROVAL" --> APP["Human Approval Workflow<br/>(Control Dashboard)"]
    APP -- "Approved + Single-Use Consume" --> GW
    OPA -- "ALLOW" --> GW
    GW -- "Only on ALLOW (+ Atomic Consume)" --> MCP["Protected Downstream MCP Server<br/>(read_report, create_summary, send_summary)"]
    GW --> AUD
```

## 2. Runtime request flow

1. Accept MCP request on configured transport.
2. Authenticate session/agent; derive tenant and principal from trusted session.
3. Resolve registered agent, connected downstream server and tool mapping.
4. Validate tool name and arguments against pinned/validated schema.
5. Canonicalize action and resource identifiers using connector-specific logic.
6. Load active Intent Contract, capability grant and policy version.
7. Construct trusted authorization input: principal, action, resource, tenant, agent, context, grant, risk attributes.
8. Call OPA PDP with a strict timeout.
9. If result is DENY or invalid/error: write decision audit and return stable denial.
10. If REQUIRE_APPROVAL: create pending approval bound to canonical action digest; return pending state; do not execute.
11. If ALLOW: verify capability and current revocation/policy state.
12. Execute downstream call using gateway-held credentials and idempotency key where supported.
13. Persist outcome and audit event.
14. Return sanitized downstream result to agent.

## 3. PEP and PDP

- **PEP:** BOUNDARY Gateway. It is responsible for enforcing decisions and controlling execution.
- **PDP:** OPA in v1. It evaluates policy input and returns a structured decision.
- **Policy administration:** Control API stores versioned policy/contract artifacts and publishes validated bundles to OPA.
- **Default deny:** missing/unknown result, timeout, malformed response, policy error or unavailable PDP is DENY.

OPA is selected for v1 because it provides a clear separation between policy decision and enforcement and has a local deployment model. Do not embed policy logic in route handlers. Keep a `PolicyDecisionProvider` interface so Cedar can be evaluated later through an ADR and benchmark.

## 4. Intent Contract model

Intent Contract is a structured, versioned authorization document—not a natural-language prompt and not an LLM decision.

Illustrative document:

```json
{
  "contract_id": "ic_demo_001",
  "version": 1,
  "principal": {"type": "agent", "id": "agent_demo"},
  "tenant_id": "tenant_demo",
  "expires_at": "2026-12-01T00:00:00Z",
  "rules": [
    {
      "effect": "allow",
      "actions": ["reports.read"],
      "resources": ["report:/reports/**"]
    },
    {
      "effect": "allow",
      "actions": ["reports.create_summary"],
      "resources": ["file:/reports/output/**"]
    },
    {
      "effect": "allow",
      "actions": ["email.send_summary"],
      "resources": ["recipient:manager@example.test"],
      "constraints": {"max_classification": "internal"}
    },
    {
      "effect": "deny",
      "actions": ["files.delete", "permissions.grant"],
      "resources": ["*"]
    }
  ],
  "approval_rules": [
    {"actions": ["email.send_summary"], "when": "always"}
  ]
}
```

The production schema must not allow arbitrary expressions or executable code. `when` above is illustrative only; actual v1 schema uses enumerated condition types, not free-form expressions. Resource matching must be canonical and connector-specific; do not use naive string prefix checks that allow path traversal.

## 5. Capability model

A capability is a scoped authorization artifact. Initial v1 design:
- Random opaque bearer value with at least 256 bits of entropy.
- Store only a cryptographic hash of the token.
- Database record contains grant metadata and status.
- Token presented only to BOUNDARY, never to the model/tool.
- Verify hash, tenant, principal, audience, action, resource, expiry, policy version and revocation.
- Capability does not override a current explicit deny.
- Delegation creates a child grant whose scope is the intersection of parent scope and requested child scope.
- Child expiry cannot exceed parent expiry.
- Revoke parent => all descendants denied (query ancestry or maintain revocation lineage).

JWTs are not required for v1. Opaque tokens simplify revocation and prevent claims from becoming stale. If stateless signed tokens are considered later, ADR must cover key rotation, revocation, replay and audience binding.

## 6. Approval lifecycle

```text
REQUESTED -> APPROVED -> CONSUMED
     |           |
     v           v
  EXPIRED      REVOKED
     |
     v
   DENIED
```

Approval is bound to:
- tenant and requesting principal
- agent and gateway
- tool/action/resource
- canonical arguments digest
- policy/contract version
- request expiry
- unique approval ID and nonce

On approval, gateway re-evaluates current policy and capability, verifies digest equality, atomically consumes approval, then executes. An approval is not a reusable permission.

## 7. Service/module boundaries

- `gateway`: MCP server, request/session lifecycle, PEP.
- `connectors`: downstream MCP clients and tool schema mapping.
- `identity`: users, service principals, agent registration and sessions.
- `contracts`: schema, validation, versioning and publication.
- `policy`: PDP adapter, OPA client, policy bundle generation.
- `capabilities`: issuance, validation, attenuation and revocation.
- `approvals`: request, approve/reject, expiry and consumption.
- `execution`: idempotency, downstream invocation and outcome tracking.
- `audit`: event schema, redaction and persistence.
- `control-api`: REST API for admin/developer operations.
- `web`: approval and admin console (hackathon minimal).
- `benchmark`: attack and usability scenarios.

## 8. Deployment topology

Hackathon/local:
- One TypeScript application process.
- PostgreSQL container.
- OPA container.
- Optional demo MCP server container.
- Docker Compose network; no public exposure for Postgres/OPA.
- Gateway exposes only required MCP/API ports.

Production evolution:
- Separate runtime and control-plane deployments.
- OPA sidecars or local PDP near gateway.
- Managed Postgres with encryption/backups.
- KMS-backed encryption for connector secrets.
- Secret manager, TLS, WAF/rate limits, metrics/tracing, backup/restore, multi-AZ.
- Per-tenant isolation and resource quotas.

Do not introduce Redis in hackathon MVP. PostgreSQL is sufficient for persistence and atomic state. Add Redis only after a measured requirement for distributed ephemeral state, rate limiting or caching.

## 9. Transport support

MCP-first does not mean universal transparent interception:
- Streamable HTTP: support explicit gateway endpoint; implement MCP authorization requirements when exposing protected HTTP resources.
- stdio: support explicit local process wrapping/configuration; do not pretend the HTTP OAuth flow applies to stdio.
- Legacy SSE: only if needed and supported by pinned SDK; otherwise defer.
- Direct tool API calls bypass the gateway unless the protected service itself enforces BOUNDARY credentials/capabilities.

## 10. Failure semantics

- OPA timeout/error: DENY.
- Database unavailable before authorization: DENY.
- Audit write failure before consequential execution: DENY.
- Approval service unavailable: DENY if approval required.
- Connector timeout after request sent: outcome UNKNOWN unless downstream idempotency/status check proves result.
- Process crash after side effect before outcome persistence: reconcile using downstream idempotency/status; do not blindly retry.
