import { z } from "zod";

export const ConfigSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "staging", "production"]).default("development"),
  BOUNDARY_HOST: z.string().default("127.0.0.1"),
  BOUNDARY_PORT: z.coerce.number().default(8787),
  BOUNDARY_LOG_LEVEL: z.enum(["trace", "debug", "info", "warn", "error"]).default("info"),
  DATABASE_URL: z.string().default("postgresql://boundary:boundary_dev_only@127.0.0.1:5433/boundary_dev"),
  OPA_URL: z.string().default("http://127.0.0.1:8181"),
  OPA_DECISION_PATH: z.string().default("/v1/data/boundary/authz/decision"),
  OPA_TIMEOUT_MS: z.coerce.number().default(1000),
  PREFER_OPA: z
    .preprocess((v) => v === "true" || v === true, z.boolean())
    .default(false),
  FAIL_CLOSED_ON_OPA: z
    .preprocess((v) => v === "true" || v === true, z.boolean())
    .default(false),
  DOWNSTREAM_MCP_URL: z.string().optional(),
  CONTROL_API_URL: z.string().optional(),
  BOUNDARY_DEV_API_KEY: z.string().default("dev_boundary_secret_key_87162983712893719283719"),
  BOUNDARY_TOKEN_PEPPER: z.string().default("dev_pepper_crypto_secure_random_seed_98712398127398127"),
  CONTROL_API_PORT: z.coerce.number().default(8080),
  GATEWAY_PORT: z.coerce.number().default(3000),
  DEMO_SERVER_PORT: z.coerce.number().default(3001),
  DASHBOARD_PORT: z.coerce.number().default(5173),
});

export type Config = z.infer<typeof ConfigSchema>;

let cachedConfig: Config | null = null;

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  if (cachedConfig) {
    return cachedConfig;
  }
  const parsed = ConfigSchema.safeParse(env);
  if (!parsed.success) {
    throw new Error(`Configuration validation failed: ${JSON.stringify(parsed.error.format())}`);
  }
  cachedConfig = parsed.data;
  return cachedConfig;
}

export function resetConfig(): void {
  cachedConfig = null;
}
