# 12-Month Product Roadmap

This roadmap is a planning baseline, not a promise of market capture. Reprioritize based on user evidence and security findings through ADRs.

## Month 1 — Working enforcement kernel
- Hackathon vertical slice.
- MCP gateway and downstream connector.
- OPA policy decision.
- Intent Contract schema.
- Basic approval and capability path.
- Reproducible benchmark.
- Interview 15–25 agent developers/security engineers.

## Months 2–3 — Reliable self-hosted developer product
- Stable config and migrations.
- TypeScript SDK.
- Docker deployment and examples.
- Tool schema pinning.
- Robust idempotency/outcome handling.
- Threat-model review.
- 3–5 design partners using real non-critical workflows.

## Months 4–5 — Interoperability and Python
- Python SDK.
- More agent runtime examples.
- HTTP MCP auth support.
- Policy simulation and test fixtures.
- Capability attenuation and revocation.
- Public docs and versioning.
- Measure integration time and adoption.

## Month 6 — Security credibility
- Independent review of core authorization path.
- Expanded red-team suite.
- Reproducible benchmark release.
- Vulnerability disclosure process.
- Fixes prioritized over feature count.

## Months 7–8 — Team and organization features
- Team roles and approvers.
- Central policy distribution.
- Agent inventory.
- Audit export/retention controls.
- Pilot with 3–5 organizations.

## Months 9–10 — Hosted beta
- Tenant isolation.
- Managed control plane.
- Metering and billing experiment.
- Operational SLOs and incident response.
- Paid design partners.

## Months 11–12 — Commercial validation and expansion
- Refine pricing and packaging.
- Expand supported agent runtimes.
- Enterprise identity integration if demanded.
- External security assessment.
- Decide next market based on adoption, retention and willingness to pay.

## Quarterly gates

- **Q1:** Does the gateway reliably prevent unauthorized side effects without breaking legitimate tasks?
- **Q2:** Can external developers integrate it and keep it deployed?
- **Q3:** Will organizations pay for central management and audit?
- **Q4:** Are retention, expansion and support economics viable?

If a gate fails, fix the underlying issue before adding breadth.
