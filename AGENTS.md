# AGENTS.md — Instructions for all coding agents

This file is mandatory context for every human or automated contributor. Read it before changing files.

## Mission

Build BOUNDARY as a deterministic, MCP-first authorization gateway. The product is security infrastructure, not an AI assistant. No model is allowed to make the final authorization decision.

## Source-of-truth order

1. `docs/DECISIONS.md` and accepted ADRs
2. `docs/PRODUCT_CHARTER.md`
3. `docs/PRD.md`
4. `docs/ARCHITECTURE.md`
5. `docs/SECURITY.md` and `docs/THREAT_MODEL.md`
6. `docs/API_SPEC.md`, `docs/DATA_MODEL.md`
7. `docs/IMPLEMENTATION.md`
8. Tests and current code

When sources conflict, stop and report the conflict. Do not guess.

## Non-negotiable engineering rules

- TypeScript strict mode. No `any` unless justified inline and reviewed.
- Validate every untrusted boundary with runtime schemas (Zod or equivalent).
- Default deny on every authorization uncertainty.
- Authorization must be checked immediately before a protected side effect.
- Do not expose downstream credentials to the agent.
- Do not log secrets, bearer tokens, raw authorization headers, full sensitive payloads or approval secrets.
- Use cryptographically secure randomness for secrets and capability identifiers.
- Store only hashes of opaque bearer tokens where possible.
- Capability tokens must be audience-bound, action/resource-scoped, short-lived and revocable.
- Never trust agent-supplied `user_id`, `tenant_id`, `principal_id`, `tool_owner` or approval state. Derive identity from authenticated context.
- Every database query must be tenant-scoped after authentication.
- Use parameterized SQL and transactions for state transitions.
- Add idempotency to side-effect execution and approval decisions.
- Do not claim exactly-once execution across arbitrary downstream systems. Design for at-least-once delivery with idempotency keys and explicit uncertain outcomes.
- Do not retry non-idempotent external actions unless the downstream connector supports a safe idempotency mechanism.
- Do not add an unprotected direct connector path.
- Do not let tool output or resource content alter policy or grant state.
- Policy changes are versioned and auditable.
- Approval is bound to a specific action digest, principal, resource, arguments digest, policy version and expiry. Any material change invalidates approval.
- Fail closed if OPA, the database, identity verification or approval validation is unavailable.
- Keep the core gateway small. Avoid microservices until measured scale or isolation requirements justify them.

## Security review required for

Authentication, authorization, token issuance/verification, policy evaluation, connector execution, approval workflows, secrets, audit logging, tenant isolation, migrations and deployment configuration.

## Required workflow for every change

1. Read relevant docs and current implementation.
2. State the requirement and threat addressed.
3. Make the smallest coherent change.
4. Add positive, negative, boundary and failure-mode tests.
5. Run formatting, lint, typecheck, unit tests and relevant integration/security tests.
6. Update API/schema/docs and ADRs when behavior changes.
7. Report exact commands and results. Never claim a test passed if it was not run.

## Definition of done

A feature is not done because it compiles. It is done only when:
- Acceptance criteria are met.
- Security-negative tests exist.
- Failure behavior is defined.
- Logs/audit events are correct and redact sensitive data.
- API and docs match behavior.
- Tests have actually run and results are reported.

## Prohibited shortcuts

- No mock authorization in production paths.
- No hardcoded secrets or default production credentials.
- No permissive CORS.
- No `allow` fallback when OPA errors or times out.
- No arbitrary JavaScript policy expressions.
- No `eval`, dynamic code execution or shell interpolation of user-controlled values.
- No silent policy migration or breaking API change.
- No unsupported claims such as “prompt-injection proof”, “unhackable” or “100% secure”.

## Scope discipline

Do not implement hosted SaaS, billing, enterprise SSO, a visual policy builder, arbitrary browser control, autonomous remediation or an LLM intent compiler during the hackathon vertical slice unless the product owner explicitly changes scope through an ADR.

## Commit and change hygiene

Use conventional commits where practical. Keep PRs small. Each PR should include purpose, design, tests, risks and docs changed. Never rewrite shared history without explicit approval.
