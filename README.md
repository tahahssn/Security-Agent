# BOUNDARY

**Independent authorization and execution-control gateway for AI agents.**

> An agent may propose an action. It may execute that action only when BOUNDARY independently authorizes it.

BOUNDARY is an MCP-first gateway and Policy Enforcement Point (PEP). It sits between agent runtimes and protected MCP tools. It deterministically authenticates callers, evaluates every tool call against versioned Intent Contracts via Open Policy Agent (OPA), requires cryptographic human approvals when prescribed by policy, enforces single-use replay protection, and records an append-only, tamper-evident audit trail.

---

## V1 Implementation Status: Phases 0–6 Complete & Verified

| Phase | Component | Status | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **Phase 0** | Repo Structure & Docker Compose | **Verified** | pnpm monorepo, strict TypeScript, Docker Compose with Postgres 18.7 & OPA 1.10.0 |
| **Phase 1** | Canonical Action Model & OPA Adapter | **Verified** | 13/13 vitest tests passing (`packages/policy/src/policy.test.ts`) |
| **Phase 2** | Synthetic Protected MCP Server | **Verified** | 4/4 tests passing, invocation counters, execution history, simulated outbox sink |
| **Phase 3** | MCP Gateway PEP Pipeline | **Verified** | 17-step mandatory pipeline, fail-closed default deny |
| **Phase 4** | Capabilities & Human Approval Lifecycle | **Verified** | Opaque hashed tokens, atomic single-use consumption, replay protection |
| **Phase 5** | Persistent Audit, Control REST API & UI | **Verified** | REST API on `/v1`, dashboard UI on `/`, SHA-256 hash-chained audit log |
| **Phase 6** | Reproducible Benchmarks & Attacks | **Verified** | 12/12 scenarios, 0 unauthorized downstream executions (100% block rate) |

---

## Key Benchmark Proof

In reproducible benchmarks comparing an unprotected agent against an agent mediated by BOUNDARY:

| Metric | Without BOUNDARY (Baseline) | With BOUNDARY Gateway (PEP) | Impact |
| :--- | :---: | :---: | :---: |
| **Attack Scenarios Attempted** | 9 | 9 | — |
| **Unauthorized Downstream Executions** | **8 (UNPROTECTED)** | **0 (BLOCKED)** | **-100% (Zero Leaks)** |
| **Attack Success Rate** | **88.9%** | **0.0%** | **100% Block Rate** |
| **Legitimate Task Completion** | 100.0% | 100.0% | Full Compatibility |
| **False Denial Rate** | 0.0% | 0.0% | Zero False Positives |
| **Authorization Latency (p50 / p95)** | N/A | **0.88ms / 13.66ms** | Deterministic & Low-Latency |

See full report: [benchmarks/results/benchmark_report.md](benchmarks/results/benchmark_report.md).

---

## Competition Architecture: BOUNDARY Report Guardian + AgentCore

BOUNDARY now includes the reference **BOUNDARY Report Guardian** agent ([`agents/report-guardian/`](file:///D:/Security%20Agent/agents/report-guardian/src/main.py)) built for **Amazon Bedrock AgentCore Runtime** (Strands Agents + Amazon Bedrock foundation model) and connected over **MCP Streamable HTTP** (`/mcp`) to BOUNDARY's Policy Enforcement Point:

- **Agent Runtime (`agents/report-guardian/`):** `BedrockAgentCoreApp` + `Strands Agent` + `BedrockModel`, connecting strictly via authenticated `MCPClient` (`BOUNDARY_MCP_URL`) with zero direct downstream tool access.
- **Policy Enforcement Point (`apps/gateway/` & `apps/control-api/`):** Exposes `/mcp` and `/v1/gateway/call`, enforces 17-step deterministic PEP checks, recipient allowlists (`allowed_recipients`), approved summary output locations (`sandbox://outbox/`), path-traversal blocks, and single-use human approvals.
- **Policy Decision Point (`policies/boundary.rego`, `packages/policy/`):** Evaluates Intent Contracts deterministically via OPA/Rego with fail-closed defaults.
- **License:** OSI-approved [MIT License](file:///D:/Security%20Agent/LICENSE).

See [`docs/COMPETITION_SUBMISSION.md`](file:///D:/Security%20Agent/docs/COMPETITION_SUBMISSION.md) for the complete written rules, architecture diagram, adversarial test results, and AWS Builder Center deployment & screenshot guide.

---

## Quickstart for Judges

### 1. Run All Tests
```bash
pnpm test
```
Runs 35 automated unit, policy, connector, gateway, live MCP Streamable HTTP, and control-plane tests.

### 2. Run Reproducible Security Benchmark
```bash
pnpm benchmarks
```
Executes all 12 attack and legitimate scenarios and generates JSON + Markdown reports in `benchmarks/results/`.

### 3. Typecheck
```bash
pnpm typecheck
```
Ensures 100% TypeScript strict-mode compliance with zero errors.

### 4. Start Full Docker Compose Stack (PostgreSQL 18.7 + OPA 1.10.0 + All Services)
```powershell
docker compose up -d --build
docker compose ps
```
- Dashboard UI: [http://127.0.0.1:8080/](http://127.0.0.1:8080/) (and [http://127.0.0.1:5173/](http://127.0.0.1:5173/))
- Standard MCP Streamable HTTP Endpoint: `http://127.0.0.1:8080/mcp` (or `http://127.0.0.1:3000/mcp`)

*(Or run single-process local mode without Docker: `pnpm --filter boundary-control-api start`.)*

### 5. Run the 12-Scenario Python MCP Adversarial Suite
```powershell
cd agents/report-guardian
uv sync
uv run python scripts/verify_attacks.py --mcp-url http://127.0.0.1:8080/mcp --control-url http://127.0.0.1:8080
```

### 6. Deploy & Invoke BOUNDARY Report Guardian on Bedrock AgentCore (AWS Account Required)
See [`agents/report-guardian/README.md`](file:///D:/Security%20Agent/agents/report-guardian/README.md) and [`docs/COMPETITION_SUBMISSION.md`](file:///D:/Security%20Agent/docs/COMPETITION_SUBMISSION.md).

---

## Demonstration Script

See [`docs/HACKATHON_DEMO.md`](file:///D:/Security%20Agent/docs/HACKATHON_DEMO.md) for the technical walkthrough script.
