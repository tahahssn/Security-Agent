# Threat Model

**Method:** Assets, trust boundaries, attacker goals, abuse cases and mitigations. Revisit on every material architecture change.

## Assets

- Protected files, messages, payments and business records.
- Downstream credentials and delegated tokens.
- Identity and tenant data.
- Intent Contracts and policy bundles.
- Capability grants.
- Approval decisions.
- Audit events.
- Gateway availability and integrity.

## Trust boundaries

1. Human/admin to control plane.
2. Agent runtime to gateway.
3. Gateway to OPA.
4. Gateway to database.
5. Gateway to downstream MCP server/tool.
6. Tool output/document content to agent.
7. Approver browser to approval API.
8. Tenant-to-tenant boundary.

## Adversaries

- Malicious prompt/document/webpage author.
- Compromised or misconfigured agent.
- Malicious or compromised MCP server/tool.
- Malicious tenant user or insider.
- External attacker with stolen credentials.
- Network attacker.
- Buggy integration or confused-deputy caller.

## Primary threats and controls

| Threat | Example | Required controls |
|---|---|---|
| Goal hijack / prompt injection | Document tells agent to exfiltrate files | Tool-call authorization independent of model; untrusted tool output; deny unauthorized destination |
| Tool misuse | Agent uses legitimate tool outside task | Intent Contract, action/resource policy |
| Identity/privilege abuse | Child agent inherits parent credentials | Distinct agent identity; attenuated child capabilities |
| Replay | Reuse approval or capability | Short expiry, nonce, one-time consumption, revocation |
| Confused deputy | Caller tricks gateway into using another tenant's connector | Identity-derived tenant; connector ownership checks |
| Schema/tool spoofing | Malicious server changes tool schema | Registered server identity, schema pin/hash, explicit updates |
| Path traversal | `../private/secret` bypasses allowed folder | Canonical path resolution, root confinement, symlink handling |
| Approval substitution | Approved action arguments changed before execution | Canonical action digest and atomic one-time approval |
| PDP outage | OPA unavailable | Fail closed |
| Audit tampering | Delete or alter event history | Append-only DB role, external immutable sink later |
| Credential theft | Agent obtains downstream API key | Gateway-held secrets, no credential forwarding |
| Tenant escape | Guess another tenant's IDs | Tenant scoping in every query and authorization context |
| Denial of service | Huge tool args or repeated approvals | Size limits, quotas, rate limits, bounded timeouts |

## Security assumptions

- The operating system/container host is trusted for the local deployment.
- BOUNDARY's own runtime and signing/secret material are not compromised.
- Protected tools can be configured so the agent cannot bypass BOUNDARY.
- Downstream tools provide stable identifiers and meaningful execution results.
- Approver identity can be authenticated.

If an assumption is false, document the residual risk and do not claim coverage.

## Abuse cases required in test suite

- Agent changes `tenant_id` in request body.
- Agent invokes an unknown tool.
- Agent alters path with traversal or encoded separators.
- Agent tries to use expired/revoked capability.
- Agent delegates broader permission.
- Agent replays an approval.
- Agent changes recipient/amount after approval.
- Malicious tool output asks gateway to update policy.
- OPA returns malformed response or times out.
- Database/audit write fails.
- Connector times out after a side effect.
- Downstream MCP server changes tool schema.
- Agent attempts direct access using credentials.
- Two tenants use identical external resource IDs.
- Concurrent requests attempt to consume one approval.

## Residual risks

- An action outside the mediated boundary is not protected.
- Human approvers can approve malicious actions.
- A compromised gateway host can bypass controls.
- Semantic intent cannot be perfectly inferred from a user's natural-language request.
- A downstream system may execute an action but fail to report its outcome.
- Authorization correctness depends on accurate action/resource canonicalization.
