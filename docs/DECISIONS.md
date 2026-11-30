# Architecture and Product Decisions

This file records locked baseline decisions. Decisions are stable, not immutable: changes require an ADR with rationale, alternatives, risks, migration and affected documents.

## Accepted baseline decisions

### D-001 — Product category
BOUNDARY is agent authorization and execution-control infrastructure, not an AI agent or chatbot.

### D-002 — MCP-first
MCP is the first integration protocol. The gateway is an MCP server to agents and MCP client to downstream servers.

### D-003 — Enforcement architecture
Gateway is the Policy Enforcement Point (PEP); OPA is the Policy Decision Point (PDP). PDP never executes tools.

### D-004 — Deterministic authorization
No LLM decides allow/deny/approval. Natural-language policy compilation is out of scope for v1.

### D-005 — Intent Contracts
Permissions are represented as typed, versioned, schema-validated documents. No arbitrary executable expressions.

### D-006 — Default deny
Unknown action/resource, missing identity, policy error, timeout or dependency failure denies execution.

### D-007 — Capability grants
Use short-lived opaque random tokens, hash at rest, audience and scope bound, revocable. JWT is deferred.

### D-008 — Approval binding
Approval binds to principal, action, resource, arguments digest, contract version and expiry; one-time consumption only.

### D-009 — Modular monolith
One TypeScript application with strict module boundaries for hackathon and early product. Split services only with measured justification.

### D-010 — Data store
PostgreSQL is the system of record. Redis is not required for v1.

### D-011 — Deployment
Docker Compose for local reproducibility. Self-hosted first; hosted control plane later.

### D-012 — Open-core
Self-hosted gateway and SDKs form the adoption surface. Hosted management features are a later commercial layer.

### D-013 — SDK sequence
TypeScript first, Python second.

### D-014 — Security benchmark
Security and legitimate-task usability are evaluated together.

### D-015 — No universal interception claim
Only actions routed through protected, enforced paths are covered. Direct bypass must be prevented or explicitly called out.

## ADR process

Create `docs/adr/NNNN-title.md` with:
- Status: proposed/accepted/rejected/superseded
- Context and problem
- Decision
- Alternatives considered
- Security implications
- Operational implications
- Migration and compatibility
- Documents/code/tests affected
- Date and owner

Never overwrite an accepted decision silently.
