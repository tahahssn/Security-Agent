# Data Model

PostgreSQL is the system of record for v1. UUID primary keys; timestamps in UTC; tenant scope on all tenant-owned rows.

## Entity relationships

```text
tenants
  ├── users
  ├── agents
  ├── mcp_servers ── mcp_tools
  ├── contracts ── contract_versions
  ├── capabilities (parent_capability_id self-reference)
  ├── approvals
  ├── authorization_decisions
  ├── executions
  └── audit_events
```

## Tables

### tenants
- `id uuid PK`
- `name text`
- `status text CHECK active|suspended`
- `created_at timestamptz`

### users
- `id uuid PK`
- `tenant_id uuid FK`
- `external_subject text`
- `email text`
- `role text CHECK owner|admin|approver|developer|viewer`
- `status text`
- unique `(tenant_id, external_subject)`

### agents
- `id uuid PK`
- `tenant_id uuid FK`
- `name text`
- `runtime_type text`
- `credential_hash bytea`
- `status text`
- `created_at`, `updated_at`
- unique `(tenant_id, name)`

### mcp_servers
- `id uuid PK`
- `tenant_id uuid FK`
- `name text`
- `transport text CHECK stdio|streamable_http`
- `endpoint text nullable`
- `credential_secret_ref text nullable`
- `identity_fingerprint text nullable`
- `status text`
- `created_at`, `updated_at`

### mcp_tools
- `id uuid PK`
- `tenant_id uuid FK`
- `server_id uuid FK`
- `tool_name text`
- `schema_json jsonb`
- `schema_hash text`
- `action_key text`
- `resource_mapping_key text`
- `enabled boolean`
- `discovered_at timestamptz`
- unique `(server_id, tool_name)`

### contracts
- `id uuid PK`
- `tenant_id uuid FK`
- `name text`
- `status text CHECK draft|active|revoked`
- `created_by uuid FK users`
- `created_at`, `updated_at`

### contract_versions
- `id uuid PK`
- `tenant_id uuid FK`
- `contract_id uuid FK`
- `version integer`
- `schema_version integer`
- `document jsonb`
- `document_hash text`
- `status text CHECK draft|validated|published|superseded`
- `published_at timestamptz nullable`
- unique `(contract_id, version)`

### capabilities
- `id uuid PK`
- `tenant_id uuid FK`
- `token_hash bytea`
- `issuer_type text`
- `issuer_id uuid`
- `subject_agent_id uuid FK agents`
- `audience text`
- `actions text[]`
- `resource_constraints jsonb`
- `parent_capability_id uuid nullable FK capabilities`
- `contract_version_id uuid FK contract_versions`
- `expires_at timestamptz`
- `revoked_at timestamptz nullable`
- `max_uses integer nullable`
- `uses integer default 0`
- `created_at timestamptz`
- unique `(token_hash)`

### approvals
- `id uuid PK`
- `tenant_id uuid FK`
- `requesting_agent_id uuid FK agents`
- `approver_user_id uuid nullable FK users`
- `action_key text`
- `resource_ref text`
- `arguments_digest text`
- `policy_version_id uuid FK contract_versions`
- `status text CHECK pending|approved|rejected|expired|consumed|cancelled`
- `expires_at timestamptz`
- `decided_at timestamptz nullable`
- `consumed_at timestamptz nullable`
- `idempotency_key text`
- `created_at timestamptz`
- unique `(tenant_id, idempotency_key)`

### authorization_decisions
- `id uuid PK`
- `tenant_id uuid FK`
- `correlation_id uuid`
- `agent_id uuid FK agents`
- `tool_id uuid FK mcp_tools`
- `action_key text`
- `resource_ref text`
- `decision text CHECK ALLOW|DENY|REQUIRE_APPROVAL`
- `reason_codes text[]`
- `contract_version_id uuid nullable`
- `capability_id uuid nullable`
- `input_digest text`
- `pdp_latency_ms integer`
- `created_at timestamptz`

### executions
- `id uuid PK`
- `tenant_id uuid FK`
- `decision_id uuid FK authorization_decisions`
- `approval_id uuid nullable FK approvals`
- `idempotency_key text`
- `status text CHECK started|succeeded|failed|unknown`
- `downstream_request_id text nullable`
- `result_digest text nullable`
- `error_code text nullable`
- `started_at`, `completed_at`
- unique `(tenant_id, idempotency_key)`

### audit_events
- `id bigserial PK`
- `tenant_id uuid FK`
- `event_type text`
- `actor_type text`
- `actor_id text`
- `entity_type text`
- `entity_id text`
- `correlation_id uuid`
- `event_data_redacted jsonb`
- `previous_hash text nullable`
- `event_hash text`
- `created_at timestamptz`

## Indexes

- Tenant + created_at on audit_events, decisions, executions.
- Tenant + status on agents, contracts and approvals.
- Expiry/revocation lookup on capabilities.
- Contract ID + version unique.
- Tool server/name unique.
- Idempotency unique indexes.

## Database rules

- Enable foreign keys and check constraints.
- Use transactions for approval consumption, capability use counters and execution state transitions.
- Every query for tenant-owned data includes authenticated `tenant_id`.
- Application role cannot update/delete audit rows; separate migration/maintenance role.
- Do not store raw bearer tokens or full sensitive tool arguments.
- Use JSONB only for validated, versioned documents—not unbounded arbitrary payloads.

## Migration policy

- Numbered, forward-only migrations.
- CI runs migrations against an empty database and an upgrade fixture.
- No production schema mutation outside migrations.
- Backups and restore tests required before hosted production.
