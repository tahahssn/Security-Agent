# ADR-0002: Amazon Bedrock AgentCore Report Guardian Integration

- **Status:** Accepted
- **Date:** 2026-12-01
- **Owner:** BOUNDARY Engineering

## Context and Problem

BOUNDARY V1 (Phases 0–6) was built as an independent MCP authorization gateway (Policy Enforcement Point + OPA Policy Decision Point), control plane, and synthetic MCP tool server. While this implements the core deterministic enforcement kernel (D-001 through D-015), demonstrating BOUNDARY in the **AWS Builder Center — "Agents, your rules: Bedrock Managed Agents build"** competition requires a real, deployed AI agent running on **Amazon Bedrock AgentCore Runtime** (or Bedrock Managed Agents) whose tool executions are governed by BOUNDARY.

Additionally, two policy enforcement refinements are required to match the Report Guardian's written rules at the deterministic PEP/PDP layer:
1. `summary.send` must enforce an explicit recipient allowlist (`allowed_recipients` / `denied_recipients`) in addition to the `sandbox://outbox/*` resource constraint and human approval requirement.
2. `summary.create` must constrain optional `output_path` destinations to the approved output location prefix (`sandbox://outbox/`).

## Decision

1. Add a reference **Amazon Bedrock AgentCore Runtime + Strands Agent** application under `agents/report-guardian/` ("BOUNDARY Report Guardian").
2. Expose a standard **MCP Streamable HTTP** endpoint (`/mcp`) on BOUNDARY Gateway using `@modelcontextprotocol/sdk` so AgentCore Runtime connects to BOUNDARY strictly over authenticated MCP (never directly to downstream tools).
3. Extend `ContractRuleSchema`, `policies/boundary.rego`, and `evaluateRegoDeterministic` with optional `conditions` (`allowed_recipients`, `denied_recipients`, `output_prefix`) while keeping full backward compatibility with existing Intent Contracts.
4. Preserve D-001, D-003, and D-004: the Strands agent on AgentCore proposes actions using a Bedrock foundation model, while BOUNDARY Gateway + OPA remains the sole, deterministic authorization and execution authority.

## Alternatives Considered

- **Embedding tool logic directly inside the Strands Python process without MCP:** Rejected because it violates D-002 (MCP-first) and D-003 (separate PEP/PDP from agent runtime) and weakens prompt-injection isolation.
- **Replacing OPA rules with Bedrock guardrails or LLM-as-judge alone:** Rejected because D-004 forbids relying on an LLM for final authorization decisions.

## Security Implications

- Prompt injection inside retrieved report documents cannot bypass recipient allowlists, restricted-path denials, output-location checks, or human approval gates because enforcement occurs outside the model boundary in BOUNDARY Gateway + OPA.
- `/mcp` requires explicit bearer/API-key authentication and never falls back to a default dev key when credentials are omitted.
- Fail-closed behavior is preserved on both ends: if BOUNDARY is unreachable or returns an error, tool side effects do not occur.

## Operational Implications

- `apps/gateway` and `apps/control-api` now provide runnable HTTP/MCP entrypoints (`pnpm --filter boundary-gateway start`, `pnpm --filter boundary-control-api start`) and auto-seed the Report Guardian tenant, agent, and Intent Contract in development mode.
- `agents/report-guardian` can run locally with `agentcore dev` against `http://127.0.0.1:8080/mcp` or be deployed to AWS with `agentcore deploy` pointing `BOUNDARY_MCP_URL` to a reachable BOUNDARY endpoint.

## Documents / Code / Tests Affected

- `LICENSE`
- `packages/contracts/src/index.ts`
- `packages/policy/src/rego-evaluator.ts`
- `policies/boundary.rego`
- `apps/demo-mcp-server/src/index.ts`
- `apps/gateway/src/mcp-http.ts`, `apps/gateway/src/index.ts`
- `apps/control-api/src/index.ts`
- `agents/report-guardian/*`
- `tests/integration/mcp_gateway_guardian.test.ts`
- `docs/COMPETITION_SUBMISSION.md`, `README.md`
