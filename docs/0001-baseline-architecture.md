# ADR 0001: BOUNDARY v1 Baseline Architecture

- Status: Accepted
- Date: 2026-11-29

## Context

BOUNDARY needs a hackathon-sized implementation that can evolve into a security-sensitive developer product. The product must demonstrate real enforcement rather than prompt filtering or a dashboard-only simulation.

## Decision

Adopt an MCP-first gateway implemented as a TypeScript modular monolith. The gateway is the PEP. OPA is the PDP. PostgreSQL is the system of record. Intent Contracts are typed and versioned. Capabilities are opaque, short-lived and scoped. Approval is action-digest-bound and single-use. Docker Compose provides local dependencies. TypeScript SDK precedes Python. Self-hosted open-core precedes hosted SaaS.

## Alternatives considered

- LLM-only guardrails: rejected because model reasoning is not an independent enforcement boundary.
- Dashboard-only monitoring: rejected because post-hoc visibility does not prevent side effects.
- Cedar as v1 PDP: credible alternative; deferred to avoid adding a second policy implementation before MVP. Revisit with benchmark and operational comparison.
- Redis: deferred because PostgreSQL is adequate for first version.
- Microservices: rejected for MVP due to operational overhead.
- JWT capabilities: deferred in favor of opaque revocable tokens.

## Consequences

The product only protects mediated actions. Deployment must prevent bypass. OPA availability is security-critical and fails closed. The modular monolith is easier to ship but requires strict module boundaries. The v1 policy schema is intentionally constrained.
