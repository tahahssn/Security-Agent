# Deployment and Operations

## Local development

Docker Compose is recommended for reproducible local dependencies. The Node application may run on the host during development; Postgres and OPA run in containers.

Services:
- `postgres`: private database, persistent named volume.
- `opa`: local policy decision point; private network only.
- `boundary`: application (can run on host first).
- `demo-mcp-server`: sandbox protected tools.

## Docker rules

- Pin images to tested versions; do not use `latest` for release builds.
- Use health checks and dependency readiness.
- Do not publish Postgres/OPA ports beyond localhost in development.
- Use non-root users where supported.
- Do not mount Docker socket into application containers.
- Use read-only filesystems and drop capabilities where feasible.
- Store no production secrets in Compose files.
- Separate demo fixtures from real customer data.

## Environment variables

See `.env.example`. Validate required variables at startup. Fail with a clear error if missing. Never print secret values.

## Production requirements before launch

- TLS and secure headers.
- Managed secret storage/KMS.
- Database encryption, backups and tested restore.
- Private networking for DB/PDP.
- Authentication and tenant isolation.
- Rate limiting and abuse monitoring.
- Metrics, traces, structured redacted logs.
- Alerting for PDP failures, deny spikes, execution unknowns and audit failures.
- Dependency, container and SBOM scanning.
- Incident response and vulnerability disclosure process.
- Data retention and deletion policy.
- Security review and penetration test.

## Operational states

Liveness only means process is alive. Readiness must fail if required DB/PDP dependencies are unavailable. A gateway may be live but not ready to execute protected actions.
