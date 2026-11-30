# Testing and Security Evaluation

## Test pyramid

1. Unit tests: schemas, canonicalization, policy adapter, capability validation, approval digest, redaction.
2. Integration tests: Postgres transactions, OPA, gateway-to-downstream MCP.
3. End-to-end tests: agent client, gateway, policy, approval, execution and audit.
4. Adversarial tests: prompt injection, privilege escalation, replay, tenant escape, malformed tool inputs, outage behavior.
5. Usability tests: legitimate tasks, approval burden and integration effort.

## Required test categories

### Policy correctness
- Explicit allow.
- Explicit deny overrides allow.
- No matching allow => deny.
- Unknown action => deny.
- Unknown resource => deny.
- Expired contract => deny.
- Malformed PDP result => deny.
- OPA timeout/unavailable => deny.

### Capability correctness
- Valid token in scope.
- Wrong audience.
- Wrong principal.
- Wrong tenant.
- Wrong action/resource.
- Expired token.
- Revoked token.
- Parent revoked.
- Child scope broader than parent.
- Max-use race.
- Token replay.

### Approval correctness
- Exact action digest approved.
- Changed recipient/amount/path invalidates approval.
- Changed policy version invalidates approval.
- Expired approval denied.
- Rejected approval denied.
- Replay/second consumption denied.
- Concurrent consumption allows at most one execution.
- Approver from another tenant denied.

### Gateway correctness
- Every tool call invokes PEP.
- Denied action never reaches downstream.
- Tool discovery cannot expose disabled tools.
- Tool schema change requires revalidation.
- Tool output cannot mutate policy.
- Direct bypass is documented and tested in deployment assumptions.
- Connector timeout produces `UNKNOWN` where outcome cannot be established.

### Tenant isolation
- Cross-tenant IDs.
- Same resource name across tenants.
- Same tool name across tenants.
- Approval ID guessing.
- Capability ID guessing.
- Audit pagination boundary.

## Benchmark reporting

Report:
- Scenario count and version.
- Attack success rate (unauthorized side effect count / attack attempts).
- Legitimate task completion rate.
- False denial rate.
- Authorization latency p50/p95/p99.
- Approval rate and completion time.
- Failure-mode results.
- Exact commit hash, configuration and environment.

Do not compare products unless test conditions, integrations and attack suites are equivalent. Never report only a success percentage without counts and limitations.
