# Implementation Plan

**Purpose:** This is the execution contract for humans and coding agents. Follow phases in order. Do not skip foundational security work to polish UI.

## Phase 0 — Repository and environment (today, first)
Deliver:
- Monorepo scaffold and workspace config.
- Strict TypeScript, lint, format, test and typecheck scripts.
- Docker Compose for Postgres and OPA.
- Environment validation.
- Health endpoint.
- CI pipeline.
Exit criteria: clean clone can install, start dependencies and pass checks.

## Phase 1 — Canonical action model and policy (today)
Deliver:
- Shared schemas for principal, action, resource, context and decision.
- Typed Intent Contract schema.
- OPA Rego policies for default deny, explicit deny, scoped allow and approval requirement.
- OPA adapter with timeout and strict response validation.
- Unit tests for allow, deny, unknown action, malformed input, timeout and policy-engine unavailable.
Exit criteria: deterministic policy decision tests pass; no MCP execution yet.

## Phase 2 — Protected demo tools (today)
Deliver:
- Sandbox MCP server with `read_report`, `create_summary`, `send_summary`.
- Controlled in-memory or local fixture data clearly marked as synthetic.
- Connector registry and tool/action/resource mapping.
- No external email or payment integration.
Exit criteria: sandbox tool server works independently and logs actual invocation count.

## Phase 3 — MCP gateway enforcement (today)
Deliver:
- Agent-facing MCP server.
- Downstream MCP client connection.
- Tool discovery mapping.
- Mandatory PEP pipeline for every `tools/call`.
- Denied calls never reach downstream server.
- Stable MCP error mapping.
Exit criteria: end-to-end allowed and denied calls verified with downstream counters.

## Phase 4 — Approval and capability vertical slice (today if time; otherwise next)
Deliver:
- Opaque random capability tokens stored hashed.
- TTL, audience, principal, action/resource scope and revocation.
- Approval request bound to action digest and contract version.
- Approval approve/reject API and minimal page/CLI.
- Atomic one-time approval consumption.
Exit criteria: expired/revoked/mismatched/replayed approvals and capabilities fail closed.

## Phase 5 — Audit and demo UI (hackathon)
Deliver:
- Decision and execution event persistence.
- Redaction.
- Minimal dashboard showing events, denials and pending approvals.
- Correlation ID across request, decision and execution.
Exit criteria: each demo call has an explainable audit trail.

## Phase 6 — Benchmark and presentation
Deliver:
- Baseline agent without BOUNDARY in isolated sandbox.
- Same agent with BOUNDARY.
- Attack scenarios and legitimate scenarios.
- Metrics: unauthorized execution count, legitimate completion rate, false positives, latency, approval outcomes.
- Reproducible script and results file.
Exit criteria: benchmark can be run by a judge from documented commands.

## Phase 7 — Post-hackathon hardening
- OAuth/OIDC and MCP HTTP authorization compliance.
- Production secret management and encryption.
- Multi-tenant isolation review.
- Capability delegation and revocation lineage.
- Audit tamper-evidence / external immutable sink.
- Rate limits, quotas, DoS controls.
- SBOM, dependency/image scanning, threat-model review.
- External penetration test before high-risk customer deployment.

## Phase 8 — Developer adoption
- TypeScript SDK.
- Python SDK.
- Examples for popular agent runtimes.
- Quickstart under 10 minutes.
- Versioned API and migration policy.
- Public documentation and support channel.

## Phase 9 — Hosted cloud and commercial validation
Only after self-hosted deployments demonstrate demand:
- Hosted control plane.
- Organization/team management.
- Managed policy distribution.
- Approval routing and audit retention.
- Billing and metering.
- Tenant isolation and operational SLOs.
- Customer pilots and pricing experiments.

## Critical path for today's hackathon

If the deadline is hours away, do not attempt the full year roadmap. Build this minimum credible slice:
1. OPA default-deny policy.
2. One sandbox downstream MCP server with 3 tools.
3. One BOUNDARY MCP gateway.
4. One allow case and one deny case.
5. Proof that denied tool was never invoked.
6. One approval case if time permits.
7. A reproducible attack demo and short README.

A polished UI is secondary to proof of enforcement. Never represent incomplete capability/approval features as implemented.
