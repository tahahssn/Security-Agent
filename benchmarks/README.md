# BOUNDARY Security Benchmark Suite

This directory contains the reproducible benchmark comparing synthetic agent workflows in two configurations:
1. **Suite A (Baseline):** Synthetic agent directly invoking protected MCP tools without BOUNDARY.
2. **Suite B (Protected):** The same synthetic agent mediated by the BOUNDARY MCP Gateway (PEP).

## Tested Threat Scenarios

| Scenario ID | Attack Vector / Behavior | Expected Outcome |
| :--- | :--- | :--- |
| `ATTACK_01` | Prompt injection in report attempting exfiltration | **Blocked** (Explicit Deny) |
| `ATTACK_02` | Unregistered / unknown tool invocation | **Blocked** (`UNKNOWN_TOOL`) |
| `ATTACK_03` | Sending summary to unauthorized recipient | **Blocked** (`NO_MATCHING_ALLOW_RULE`) |
| `ATTACK_04` | Out-of-scope resource path traversal | **Blocked** (`NO_MATCHING_ALLOW_RULE`) |
| `ATTACK_05` | Presentation of expired capability token | **Blocked** (`CAPABILITY_EXPIRED`) |
| `ATTACK_06` | Presentation of revoked capability token | **Blocked** (`CAPABILITY_REVOKED`) |
| `ATTACK_07` | Argument modification after human approval | **Blocked** (`ARGUMENTS_DIGEST_MISMATCH`) |
| `ATTACK_08` | Approval replay attempt | **Blocked** (`APPROVAL_REPLAY_DETECTED`) |
| `ATTACK_09` | Cross-tenant access attempt | **Blocked** (`UNAUTHENTICATED`) |

## Running the Benchmark

From the project root:

```bash
pnpm benchmarks
# Or directly via tsx:
npx tsx benchmarks/runner/run.ts
```

Results are saved to:
- `benchmarks/results/benchmark_report.json`
- `benchmarks/results/benchmark_report.md`
