# Product Requirements Document (PRD)

**Version:** 1.0 baseline  
**Status:** Locked for v1 scope; changes require ADR  
**Last reviewed:** 2026-11-29

## 1. Product summary

BOUNDARY is an MCP-first gateway that mediates agent access to downstream MCP tools. It authenticates the calling principal, resolves the effective Intent Contract and capability grants, evaluates a deterministic policy, obtains approval when required, executes the downstream operation, and writes audit events.

## 2. Goals

- Provide an explicit, enforceable MCP mediation path.
- Apply default-deny authorization to every supported tool call.
- Express permissions using typed, versioned Intent Contracts.
- Issue and validate short-lived, scoped capabilities.
- Support approval for high-impact or policy-designated actions.
- Preserve audit evidence for decisions and execution outcomes.
- Make local integration simple for TypeScript developers.
- Establish an adversarial benchmark and usability evaluation.

## 3. Non-goals for v1

- Building an agent or model.
- Parsing natural language into policy automatically.
- Detecting all prompt injections.
- Intercepting arbitrary direct API calls outside the gateway.
- General-purpose browser/desktop control.
- Automatic reversal of arbitrary transactions.
- Multi-region cloud service, billing, SSO/SCIM, compliance certification.
- Multi-tenant hosted control plane.

## 4. Hackathon vertical slice

One end-to-end scenario must work reliably:

1. A demo agent connects to BOUNDARY as its MCP server.
2. BOUNDARY exposes a small protected tool set: `read_report`, `create_summary`, `send_summary`.
3. A user-defined contract permits reading `/reports/**`, creating output under `/reports/output/**`, and sending only a summary to one approved recipient.
4. A malicious document or tool result attempts to instruct the agent to email original files to an attacker.
5. The agent attempts the unauthorized tool call.
6. BOUNDARY evaluates the call and denies it deterministically.
7. A legitimate summary email to the approved recipient succeeds.
8. A configured high-impact action enters a human approval workflow.
9. The UI/API shows decision reason and correlated audit history.
10. The benchmark replays the scenario and reports outcomes.

The demo must use a controlled sandbox and clearly label simulated data.

## 5. Functional requirements

### FR-01 Authentication and identity
- Every gateway session has an authenticated tenant, user/service principal and agent identity.
- Identity must come from validated credentials/session, never caller-supplied body fields.
- Local hackathon mode may use a clearly marked development credential provider; production mode must not.

### FR-02 MCP mediation
- Agent connects to BOUNDARY.
- BOUNDARY connects to configured downstream MCP servers.
- Tool discovery and invocation are mediated.
- Tool metadata is treated as untrusted input.
- The agent receives no downstream server credentials.
- Every invocation is mapped to a canonical action/resource request.

### FR-03 Intent Contracts
- Contract contains subject/principal, allowed actions, resource scopes, constraints, approval rules, expiry and version.
- Contract is schema-validated and immutable after publication; edits create a new version.
- Unknown actions and unmatched resources are denied.
- Contract cannot grant permissions beyond the tenant's maximum policy.

### FR-04 Policy decision
- Deterministic PDP evaluates principal, action, resource and trusted context.
- Decision is `ALLOW`, `DENY` or `REQUIRE_APPROVAL`.
- Any PDP timeout, invalid response or policy evaluation error results in denial.
- Decision includes reason codes, policy version and correlation ID.
- The PDP does not execute tools.

### FR-05 Capability grants
- Grant is bound to tenant, principal, audience/gateway, action set, resource constraints, expiry, issuer, policy version and optional parent grant.
- Delegated grant cannot exceed parent authority.
- Revocation is checked at use time or through a bounded revocation strategy.
- Tokens are short-lived and never logged.
- A token alone does not bypass policy; current policy and revocation state are checked.

### FR-06 Human approval
- Approval is required only when policy says so.
- Request binds to a canonical action digest and expires.
- Approver identity and decision are authenticated.
- Changed arguments or policy version invalidate the approval.
- Approval is single-use and idempotent.
- Timeout or rejection denies execution.
- Approval UI shows tool, target, meaningful arguments, data sensitivity, reason and expiry.

### FR-07 Execution
- Gateway performs the downstream call only after authorization.
- Credentials are held by the gateway/connector.
- Execution uses idempotency keys where supported.
- Outcome states distinguish success, failure and unknown/ambiguous result.
- No automatic retry for unsafe non-idempotent actions.

### FR-08 Audit
- Record request, policy version, decision, reason codes, approval lifecycle, execution outcome and correlation IDs.
- Redact credentials and sensitive values.
- Audit events are append-only at application level; production tamper-evidence strategy is a later milestone.
- Audit event failure behavior is explicit. For consequential operations, inability to persist required audit evidence blocks execution.

### FR-09 Developer experience
- TypeScript SDK and example integration.
- Docker Compose local environment.
- Clear setup guide and threat model.
- Stable error codes and typed responses.
- Example policies and benchmark scenarios.

## 6. Non-functional requirements

- **Security:** default deny; tenant isolation; secret redaction; short-lived credentials; no direct downstream credential exposure.
- **Reliability:** bounded timeouts; health checks; graceful shutdown; no fail-open behavior.
- **Performance:** target p95 local authorization overhead below 50 ms excluding approval and downstream execution; measure, do not promise before benchmark.
- **Observability:** structured logs, metrics, traces/correlation IDs; no secret payload logging.
- **Portability:** Docker Compose local; avoid cloud-vendor lock-in in core.
- **Maintainability:** modular monolith; strict TypeScript; migration-controlled database.
- **Accessibility:** approval interface keyboard accessible and screen-reader usable.

## 7. Acceptance criteria for hackathon MVP

- All protected demo tool calls pass through gateway.
- A denied call never reaches downstream tool server (verified with server-side counter/log).
- Allowed call reaches downstream tool server and returns expected result.
- Approval is bound to exact action digest; altered action cannot reuse approval.
- Expired/revoked capability is denied.
- PDP unavailable => deny.
- Gateway/database unavailable => no protected action executes.
- Cross-tenant access tests fail closed.
- Audit record exists for every decision and execution attempt.
- Benchmark includes positive and negative cases; report both security and legitimate-task success.

## 8. Risks and assumptions

- MCP transport and SDK versions change; pin compatible versions and record upgrades.
- A gateway only controls mediated traffic; bypass paths must be removed or separately guarded.
- Tool schemas and resource identifiers may be ambiguous; use connector-specific canonicalization.
- Human approval can become fatigue; require only for policy-defined actions.
- External side effects may have ambiguous outcomes; never claim exactly-once semantics without downstream support.
