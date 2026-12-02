# BOUNDARY V1 — Build Process & Failure Fixes

This document records the actual engineering build sequence, integration failures uncovered during testing, and the fixes applied across the repository.

---

## 1. Initial Problem & Architecture

LLM agents that receive tool credentials directly cannot reliably resist indirect prompt injection inside retrieved documents. **BOUNDARY** separates reasoning from authorization:

1. **Agent Runtime (Untrusted):** Report Guardian runs on Amazon Bedrock AgentCore / Strands and only sees BOUNDARY's `/mcp` endpoint.
2. **Policy Enforcement Point (PEP):** BOUNDARY MCP Gateway validates authentication, schemas, canonical resources, arguments digests, capabilities, and single-use human approvals.
3. **Policy Decision Point (PDP):** Open Policy Agent (`policies/boundary.rego`) deterministically evaluates typed Intent Contracts (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`).
4. **System of Record:** PostgreSQL 18.7 persists tenants, agents, contracts, capabilities, approvals, decisions, executions, and hash-chained audit events.

---

## 2. Real Failures Uncovered & Fixed During Build

### Failure 1 — Replay & Argument-Tampering Policy Fallthrough (`ebf1418` -> `4deb9b8`)
- **What broke:** Early integration tests showed consumed approvals and tampered argument digests returning `REQUIRE_APPROVAL` instead of `DENY` (`APPROVAL_REPLAY_DETECTED` / `ARGUMENTS_DIGEST_MISMATCH`).
- **Fix:** Added explicit `consumed` and `arguments_digest` checks ahead of `REQUIRE_APPROVAL` in both `evaluateRegoDeterministic` and `policies/boundary.rego`.

### Failure 2 — Missing Recipient & Output-Location Conditions (`3f9ada6`)
- **What broke:** `ContractRuleSchema` only checked action and resource URI prefix (`sandbox://outbox/*`), meaning `send_summary` to `leaks@unauthorized-drop.attacker.com` reached `REQUIRE_APPROVAL` instead of immediate `DENY`.
- **Fix:** Added `conditions.allowed_recipients`, `conditions.denied_recipients`, and `conditions.output_prefix` to `ContractRuleSchema`, `policies/boundary.rego`, and `evaluateRegoDeterministic`, plus `..` path-traversal rejection.

### Failure 3 — Approval Digest Mismatch on MCP Retries (`3f9ada6`)
- **What broke:** Passing `approval_id` inside MCP tool arguments altered `arguments_digest`, invalidating legitimate approved retries.
- **Fix:** Extracted `approval_id` from `X-Boundary-Approval-Id`, `_meta.approval_id`, or `arguments.approval_id` and stripped it prior to `hashArguments(args)`.

### Failure 4 — Docker Compose Port 5432, Postgres 18 Volume, and Container Host Binding (`427882d`)
- **What broke:** Host port `5432` was occupied on Windows; PostgreSQL 18 rejected mounting `/var/lib/postgresql/data`; containers bound `127.0.0.1` instead of `0.0.0.0`; `.npmrc` contained a Windows `D:\` store path copied into Linux Docker builds.
- **Fix:** Mapped host port `127.0.0.1:5433:5432`, updated volume mount to `/var/lib/postgresql`, set `BOUNDARY_HOST: 0.0.0.0` in `docker-compose.yml`, and removed `.npmrc` from `Dockerfile`.

### Failure 5 — PostgreSQL Foreign Keys & `node-pg` Timestamp Objects (`427882d`)
- **What broke:** Real PostgreSQL testing caught three issues hidden by in-memory tests:
  1. `decisions.tool_id` and `decisions.contract_version_id` used random/wrong UUIDs instead of the persisted `mcp_tools.id` and `contract_versions.id`.
  2. `approvals.approver_user_id` referenced `users(tenant_id, id)`, failing when an agent ID approved a request.
  3. `node-pg` returned `Date` objects for `timestamptz` columns (`expires_at`), failing OPA's `z.string().datetime()` check (`INVALID_ARGUMENTS` on `SCEN-10`).
- **Fix:** Wired persisted tool/version UUIDs, seeded a dev approver user (`ensureDevApprover`), and normalized `Date` values to `.toISOString()` before `AuthorizationInputSchema` validation.

### Failure 6 — Rego `undefined` vs `null` & Python `mcp==2.3.0` Client Mismatches (`427882d`)
- **What broke:** In OPA, omitted JSON keys (`undefined`) made `input.approval == null` evaluate `false`; in Python `mcp==2.3.0`, `streamable_http_client` returned a 2-tuple and snake_case `res.is_error`.
- **Fix:** Replaced `== null` with `is_object(...)` / `not has_approval` in `policies/boundary.rego` and updated `agents/report-guardian` to `mcp==2.3.0`.

---

## 3. Final Local Verification Summary

- `vitest run`: **35/35 tests passed** (`5/5` files).
- `pnpm -r typecheck`: **16/16 workspace packages/apps compiled with 0 errors**.
- `verify_attacks.py` against live Docker Compose (`Postgres 18.7` + `OPA 1.10.0`): **12/12 scenarios passed**.
- `benchmarks/runner/run.ts`: **9/9 attacks blocked**, **0 unauthorized executions**, **100% legitimate task completion**.
