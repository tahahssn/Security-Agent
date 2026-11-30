# Canonical Repository Structure

```text
boundary/
├── AGENTS.md
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
├── .gitignore
├── .editorconfig
├── .env.example
├── .npmrc
├── package.json
├── pnpm-workspace.yaml
├── pnpm-lock.yaml
├── tsconfig.base.json
├── eslint.config.js
├── prettier.config.js
├── vitest.workspace.ts
├── docker-compose.yml
├── Dockerfile
├── apps/
│   ├── gateway/                 # MCP server / PEP
│   ├── control-api/             # REST control plane
│   ├── dashboard/               # Approval and admin UI
│   └── demo-mcp-server/         # Synthetic protected tools
├── packages/
│   ├── contracts/               # Shared types and runtime schemas
│   ├── policy/                  # OPA client, bundle generation, PDP interface
│   ├── capabilities/            # Opaque grants and validation
│   ├── approvals/               # Approval lifecycle and digest binding
│   ├── connectors/              # Downstream MCP clients and mappings
│   ├── execution/               # Side-effect orchestration/idempotency
│   ├── audit/                   # Event schema, redaction, persistence
│   ├── identity/                # Auth context and principal resolution
│   ├── database/                # SQL, migrations, repositories
│   ├── config/                  # Typed environment config
│   └── sdk-ts/                  # Public TypeScript SDK
├── policies/
│   ├── boundary.rego
│   ├── schemas/
│   └── fixtures/
├── python/
│   └── sdk/                     # Later phase
├── benchmarks/
│   ├── scenarios/
│   ├── fixtures/
│   ├── runner/
│   └── results/
├── migrations/
├── scripts/
├── tests/
│   ├── integration/
│   ├── e2e/
│   ├── security/
│   └── fixtures/
└── docs/
    ├── PRODUCT_CHARTER.md
    ├── PRD.md
    ├── ARCHITECTURE.md
    ├── SECURITY.md
    ├── THREAT_MODEL.md
    ├── API_SPEC.md
    ├── DATA_MODEL.md
    ├── IMPLEMENTATION.md
    ├── TESTING.md
    ├── DEPLOYMENT.md
    ├── ROADMAP.md
    ├── DECISIONS.md
    ├── REPOSITORY_STRUCTURE.md
    └── adr/
```

## Workspace rules

- `apps/*` are deployable applications only.
- `packages/*` are reusable libraries with explicit public exports.
- No circular dependencies.
- `contracts` is the lowest-level shared domain package.
- `gateway` depends on policy, capabilities, approvals, connectors, execution, audit and identity abstractions.
- `control-api` never executes downstream tools directly.
- `dashboard` calls control API only.
- `demo-mcp-server` is synthetic and must never be used as a production connector.
- `policies/` are version-controlled, reviewed and tested.
- `benchmarks/results/` stores reproducible results with commit/config metadata; do not commit secrets or personal data.
