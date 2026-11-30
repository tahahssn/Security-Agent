BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  external_subject text NOT NULL,
  email text,
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'approver', 'developer', 'viewer')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, external_subject),
  UNIQUE (tenant_id, id)
);

CREATE TABLE agents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  runtime_type text NOT NULL,
  credential_hash bytea NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id)
);

CREATE TABLE mcp_servers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  transport text NOT NULL CHECK (transport IN ('stdio', 'streamable_http')),
  endpoint text,
  credential_secret_ref text,
  identity_fingerprint text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id)
);

CREATE TABLE mcp_tools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  server_id uuid NOT NULL,
  tool_name text NOT NULL,
  schema_json jsonb NOT NULL,
  schema_hash text NOT NULL,
  action_key text NOT NULL,
  resource_mapping_key text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  discovered_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, server_id) REFERENCES mcp_servers(tenant_id, id),
  UNIQUE (server_id, tool_name),
  UNIQUE (tenant_id, id)
);

CREATE TABLE contracts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'revoked')),
  created_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id)
);

CREATE TABLE contract_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  contract_id uuid NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  schema_version integer NOT NULL,
  document jsonb NOT NULL,
  document_hash text NOT NULL,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'validated', 'published', 'superseded')),
  published_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, contract_id) REFERENCES contracts(tenant_id, id),
  UNIQUE (contract_id, version),
  UNIQUE (tenant_id, id)
);

CREATE TABLE capabilities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  token_hash bytea NOT NULL UNIQUE,
  issuer_type text NOT NULL,
  issuer_id text NOT NULL,
  subject_agent_id uuid NOT NULL,
  audience text NOT NULL,
  actions text[] NOT NULL,
  resource_constraints jsonb NOT NULL,
  parent_capability_id uuid,
  contract_version_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  max_uses integer CHECK (max_uses IS NULL OR max_uses > 0),
  uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, subject_agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, contract_version_id) REFERENCES contract_versions(tenant_id, id),
  FOREIGN KEY (tenant_id, parent_capability_id) REFERENCES capabilities(tenant_id, id),
  CHECK (expires_at > created_at),
  UNIQUE (tenant_id, id)
);

CREATE INDEX capabilities_active_lookup
  ON capabilities (tenant_id, subject_agent_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  requesting_agent_id uuid NOT NULL,
  approver_user_id uuid,
  action_key text NOT NULL,
  resource_ref text NOT NULL,
  arguments_digest text NOT NULL,
  policy_version_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'consumed', 'cancelled')),
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  consumed_at timestamptz,
  idempotency_key text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, requesting_agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, approver_user_id) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, policy_version_id) REFERENCES contract_versions(tenant_id, id),
  UNIQUE (tenant_id, idempotency_key),
  UNIQUE (tenant_id, id)
);

CREATE TABLE authorization_decisions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  correlation_id uuid NOT NULL,
  agent_id uuid NOT NULL,
  tool_id uuid NOT NULL,
  action_key text NOT NULL,
  resource_ref text NOT NULL,
  decision text NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'REQUIRE_APPROVAL')),
  reason_codes text[] NOT NULL,
  contract_version_id uuid,
  capability_id uuid,
  input_digest text NOT NULL,
  pdp_latency_ms integer CHECK (pdp_latency_ms IS NULL OR pdp_latency_ms >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, tool_id) REFERENCES mcp_tools(tenant_id, id),
  FOREIGN KEY (tenant_id, contract_version_id) REFERENCES contract_versions(tenant_id, id),
  FOREIGN KEY (tenant_id, capability_id) REFERENCES capabilities(tenant_id, id),
  UNIQUE (tenant_id, id)
);

CREATE INDEX decisions_tenant_created ON authorization_decisions (tenant_id, created_at DESC);
CREATE INDEX decisions_correlation ON authorization_decisions (correlation_id);

CREATE TABLE executions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  decision_id uuid NOT NULL,
  approval_id uuid,
  idempotency_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('started', 'succeeded', 'failed', 'unknown')),
  downstream_request_id text,
  result_digest text,
  error_code text,
  started_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  FOREIGN KEY (tenant_id, decision_id) REFERENCES authorization_decisions(tenant_id, id),
  FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals(tenant_id, id),
  UNIQUE (tenant_id, idempotency_key),
  UNIQUE (tenant_id, id)
);

CREATE TABLE audit_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  event_type text NOT NULL,
  actor_type text NOT NULL,
  actor_id text NOT NULL,
  entity_type text NOT NULL,
  entity_id text NOT NULL,
  correlation_id uuid,
  event_data_redacted jsonb NOT NULL DEFAULT '{}'::jsonb,
  previous_hash text,
  event_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_tenant_created ON audit_events (tenant_id, created_at DESC);
CREATE INDEX audit_correlation ON audit_events (correlation_id);

COMMIT;
