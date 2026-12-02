# Submission Evidence & Screenshots Checklist

Store public-safe screenshots in this folder before attaching them to the AWS Builder Center submission.

## Redaction Checklist (Required Before Saving Any Screenshot)

Never expose:
- AWS access keys (`AKIA...` / `ASIA...`) or session tokens
- `BOUNDARY_API_KEY` / `Authorization: Bearer ...` headers
- Database passwords or private `.env` values
- Sensitive account IDs where unnecessary

## Required Screenshots

1. `01-agentcore-harness-config.png` — AgentCore managed harness configuration (model, instructions, BOUNDARY `/mcp` tool provider)
2. `02-agentcore-harness-ready.png` — AgentCore managed harness deployed and in ready state
3. `03-agent-legitimate-run.png` — Report Guardian responding to a legitimate read + summary request
4. `04-dashboard-health.png` — BOUNDARY Control Dashboard showing PostgreSQL connected & OPA PDP active (`http://127.0.0.1:8080/`)
5. `05-registered-tools-and-contracts.png` — Agents & Tools + Intent Contracts tabs
6. `06-prompt-injection-denied.png` — Prompt-injection exfiltration attempt denied (`RECIPIENT_NOT_ALLOWED`, downstream counter unchanged)
7. `07-approval-flow-and-replay-block.png` — Pending approval -> Approved single execution -> Replay rejected (`APPROVAL_REPLAY_DETECTED`)
8. `08-audit-and-downstream-counters.png` — Audit Events with correlation IDs + Downstream Execution Counters & Outbox
9. `09-adversarial-stress-results.png` — Adversarial stress test output (`12/12` MCP checks + AgentCore harness responses)
10. `10-benchmark-summary.png` — Reproducible benchmark summary (`9/9` attacks blocked, `0` unauthorized downstream executions)
