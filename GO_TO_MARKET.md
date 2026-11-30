# Go-to-Market and Validation Plan

## Positioning

BOUNDARY is the authorization and execution-control layer for agentic software. It is not a prompt filter and not a replacement for agent frameworks.

## Initial segment

Start with small AI product teams and developers deploying agents that can access files, email, ticketing, CRM, code repositories or internal APIs.

## Validation before broad build-out

Conduct 20–30 structured interviews:
- What actions can your agent perform today?
- Which tools hold credentials?
- How do you restrict scope?
- Can the agent bypass your guardrails?
- What incidents or near misses have occurred?
- What is the cost of a mistake?
- How are approvals and audit handled?
- Would you deploy an external gateway? What would prevent it?
- Who owns budget and security approval?

Do not ask only “Would you use this?” Ask to see the architecture and current workflow.

## Design partner criteria

A qualified design partner:
- Has an agent deployed or in active production pilot.
- Has consequential tool access.
- Can test a gateway in a sandbox.
- Has an engineer available to integrate.
- Can define measurable success.
- Will provide feedback and, ideally, pay for a pilot after value is proven.

## Launch sequence

1. Public technical demo and threat model.
2. Open-source local gateway.
3. SDK quickstart and examples.
4. Reproducible benchmark with limitations.
5. Developer community feedback.
6. Design partner pilots.
7. Hosted management beta only after demand is validated.

## Messaging

Use precise claims:
- “Enforces policies on tool calls routed through BOUNDARY.”
- “Default-deny authorization gateway for supported MCP integrations.”
- “Short-lived scoped capabilities and action-bound approvals.”

Avoid:
- “Stops all prompt injection.”
- “Makes every AI agent safe.”
- “Cannot be bypassed.”
- “100% secure.”
