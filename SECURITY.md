# Security Requirements

## Security objectives

Confidentiality, integrity and availability of protected resources; correct attribution; least privilege; resistance to privilege escalation; reliable denial when authorization cannot be established.

## Security invariants

1. Every protected side effect has a preceding, current authorization decision.
2. No allow decision is possible without authenticated identity and a matching policy.
3. An agent cannot alter its identity, tenant, policy, capability scope or approval status by tool arguments.
4. No capability is broader than its issuer's authority.
5. No approval applies to a materially different action.
6. Downstream credentials are not exposed to the agent.
7. Policy and audit changes are attributable.
8. Tool outputs are untrusted data and cannot mutate authorization state.
9. Gateway bypass is treated as a deployment failure.
10. Authorization and audit failures do not fail open.

## Authentication

- Separate human users, service principals and agent identities.
- Use OAuth/OIDC for hosted/control-plane authentication when implemented.
- MCP HTTP authorization must follow the applicable MCP authorization specification.
- For local hackathon mode, use explicit dev-only credentials and bind to localhost.
- Do not reuse user access tokens as unrestricted agent credentials.
- Rotate credentials; support revocation.
- Validate issuer, audience, signature, expiry and scopes.

## Authorization

- PEP in gateway; PDP in OPA.
- Default deny.
- Explicit action/resource mapping.
- Tenant and principal derived from authenticated context.
- Contract version pinned into authorization/audit context.
- Use schema validation and canonical resource identifiers.
- Check current policy and revocation immediately before execution.
- Deny on policy errors and unknown actions.

## Capability security

- 256-bit random opaque tokens.
- Hash at rest using SHA-256 or keyed HMAC with server-side pepper; never store raw token.
- Short TTL, audience binding, action/resource restrictions.
- Single-purpose grants; one-time use where appropriate.
- Parent-child attenuation; child cannot broaden parent.
- Revocation and expiry checks on every use.
- Constant-time comparison where applicable.
- No token in logs, URLs, analytics or error messages.

## Human approval

- Strong approver authentication.
- Bind approval to canonical action digest, policy version, principal, target and expiry.
- One-time atomic consumption.
- Approval does not bypass current policy.
- Reject/expire on any argument change.
- Protect against CSRF, replay, confused deputy and approval phishing.
- Show human-readable impact and destination.

## Secrets and data

- Never commit `.env`, credentials, private keys or production data.
- `.env.example` contains placeholders only.
- Encrypt connector secrets at rest in production using KMS/envelope encryption.
- Minimize payload retention.
- Redact authorization headers, bearer tokens, cookies, API keys and sensitive fields.
- Do not send tool payloads to an LLM for authorization.
- Retention and deletion policy required before hosted launch.

## Network and deployment

- Postgres and OPA are private network services, not public endpoints.
- TLS for network traffic outside local development.
- Restrict egress from gateway to configured downstream destinations.
- Rate-limit auth, approval and tool calls.
- Pin container images and dependencies; scan SBOM and images.
- Run as non-root; read-only filesystem where practical; drop Linux capabilities.
- Separate dev/demo credentials from production secrets.

## Secure coding

- Runtime validation at every boundary.
- Parameterized SQL.
- No unsafe deserialization.
- No shell execution with untrusted input.
- Bounded request sizes, tool timeouts and concurrency.
- Safe path normalization and symlink policy.
- Idempotency for side effects.
- Dependency and secret scanning in CI.

## Claims policy

Never state BOUNDARY prevents all prompt injection, guarantees safety, is unhackable, or protects actions outside configured enforcement paths. Security claims must reference exact versions, configurations, tests and limitations.
