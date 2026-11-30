# Product Charter

**Status:** Locked baseline v1.0  
**Product:** BOUNDARY  
**Category:** Agent authorization and execution-control infrastructure

## Vision

Make autonomous software agents safe to delegate work to by ensuring every protected action is independently authorized at the point of execution.

## Mission

Provide a developer-friendly, framework-independent enforcement layer between AI agents and the tools/data they can affect.

## Problem

Agent runtimes can call tools using permissions that are broader and longer-lived than the task requires. Prompt injection, compromised context, mistaken plans, excessive privilege and unsafe delegation can cause legitimate tools to perform unauthorized actions. Model-level instructions and post-hoc logs do not independently enforce the user's authority boundary.

## Product thesis

A separate Policy Enforcement Point (PEP), backed by a deterministic Policy Decision Point (PDP), can constrain tool execution regardless of the agent's reasoning—provided the protected resource cannot be reached through an unmediated bypass.

## Primary customer

Developers and teams deploying agents that can access business tools, data or perform consequential actions.

## Initial user personas

1. **Agent developer:** Needs a small integration surface, SDKs, local development and clear denials.
2. **Security engineer:** Needs enforceable policies, identity, auditability and evidence of coverage.
3. **Platform/IT owner:** Needs central control over which agents can do what.
4. **Approver/business owner:** Needs actionable approval requests with context and safe review.

## Core promise

“Agents can only execute the actions they are authorized to perform through BOUNDARY-protected integrations.”

This promise is explicitly limited to covered execution paths.

## Differentiation hypotheses to validate

- Cross-agent-runtime authorization semantics.
- Intent Contracts that are readable, versioned and testable.
- Capability-based, short-lived grants and delegation attenuation.
- Enforcement at the tool execution boundary, not just prompt scanning.
- Excellent developer experience and reproducible adversarial benchmarks.

These are hypotheses, not established moats. Validate with developer interviews, integration trials and competitor analysis.

## Product values

Security over convenience when uncertain; least privilege; transparency; interoperability; minimal data collection; no dark patterns; no false assurance; user/organization control; measurable reliability.

## North-star metric

**Protected action coverage:** percentage of consequential tool invocations in a deployment that are routed through an enforced BOUNDARY path and produce a verifiable authorization decision.

Secondary metrics: successful legitimate action rate, unauthorized execution rate in benchmark scenarios, p50/p95 authorization latency, approval completion time, integration time, active protected agents, weekly protected actions and paid conversion.

## Business model hypothesis

Open-core:
- Self-hosted core gateway and SDKs remain useful and accessible.
- Hosted product may offer managed policy distribution, organization management, audit retention, approval routing, fleet visibility and enterprise integrations.
- Pricing must be validated with real customers; initial price points are experiments, not commitments.

## What success is not

GitHub stars alone, a polished dashboard without enforced execution, a demo that blocks every action, unsupported security claims, or a benchmark with only hand-picked attacks.
