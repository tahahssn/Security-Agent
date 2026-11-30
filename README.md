# BOUNDARY

**Independent authorization and execution-control infrastructure for AI agents.**

> An agent may propose an action. It may execute only when the protected execution path independently authorizes that action.

BOUNDARY is an MCP-first gateway and policy-enforcement layer. It sits between an agent runtime and protected tools. It authenticates the calling agent, evaluates every supported tool invocation against deterministic policies and scoped grants, obtains human approval when required, and records the decision and execution outcome.

## Product principles

1. **Enforce at execution time.** A policy check that is not coupled to the side effect is not enforcement.
2. **Default deny.** Missing identity, missing policy, malformed input, policy-engine failure, expired grant, or unavailable approval service must never silently become allow.
3. **No model authority.** An LLM may help a user draft a policy in a future product, but it cannot approve, modify, or bypass authorization.
4. **Least privilege.** Grants are scoped to principal, action, resource, context, audience and expiry.
5. **No hidden bypass.** A protected tool must not remain directly reachable by the agent with equivalent credentials.
6. **Explainable decisions.** Every decision has a stable reason code and policy version.
7. **Secure by default, usable by design.** Legitimate work must continue without needless approvals.
8. **Honest security claims.** BOUNDARY protects only actions routed through an enforced integration boundary. It does not claim universal protection of arbitrary agents or endpoints.

## Current product scope

- MCP-first gateway for supported MCP tool servers.
- TypeScript-first runtime and SDK; Python SDK follows.
- Deterministic policy evaluation through Open Policy Agent (OPA) in v1.
- Intent Contracts represented as versioned, typed policy documents.
- Short-lived, scoped capability grants.
- Human approval for policies that require it.
- Append-only audit events for decisions and execution outcomes.
- Self-hosted Docker deployment first; hosted control plane later.
- Reproducible security and usability benchmark suite.

## Explicitly not in v1

- A general-purpose AI agent or chatbot.
- An LLM-based authorization decision-maker.
- Universal interception of every browser, desktop, cloud-agent or direct API action.
- A guarantee that prompt injection can always be detected.
- Automatic rollback of arbitrary external side effects.
- Consumer password manager, antivirus or endpoint detection product.
- Enterprise SSO/SCIM, multi-region HA, billing, compliance certifications or managed cloud control plane before validation.

## Repository map

See [docs/REPOSITORY_STRUCTURE.md](docs/REPOSITORY_STRUCTURE.md) for the canonical tree and [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) for the build sequence.

## Local development

Prerequisites: Node.js 22 LTS, pnpm 10+, Docker Desktop with Compose v2, and Git.

```bash
corepack enable
pnpm install
cp .env.example .env
docker compose up -d postgres opa
pnpm dev
```

The initial scaffold may not yet contain all commands until implementation milestones are completed. Follow `docs/IMPLEMENTATION.md`; do not assume a command exists just because it is listed here.

## Security boundary

For an MCP deployment, the agent connects to BOUNDARY as its MCP server. BOUNDARY connects to downstream MCP servers as a client. The agent must not also possess direct credentials or network access that bypass BOUNDARY for the protected tools. For local stdio integrations, BOUNDARY must be explicitly configured as the process the agent launches. HTTP transport authorization follows the MCP authorization specification where applicable.

## Documentation authority

Read in this order:

1. `AGENTS.md`
2. `docs/PRODUCT_CHARTER.md`
3. `docs/PRD.md`
4. `docs/ARCHITECTURE.md`
5. `docs/SECURITY.md` and `docs/THREAT_MODEL.md`
6. `docs/API_SPEC.md` and `docs/DATA_MODEL.md`
7. `docs/IMPLEMENTATION.md`
8. `docs/TESTING.md`, `docs/DEPLOYMENT.md`, `docs/ROADMAP.md`
9. `docs/DECISIONS.md`

If code conflicts with these documents, do not silently choose one. Open an Architecture Decision Record (ADR), explain the conflict, and update the affected documents before implementing the change.
