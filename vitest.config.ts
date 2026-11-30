import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    testTimeout: 10000,
    include: [
      "packages/**/*.test.ts",
      "apps/**/*.test.ts",
      "tests/**/*.test.ts"
    ]
  },
  resolve: {
    alias: {
      "@boundary/contracts": path.resolve(__dirname, "packages/contracts/src/index.ts"),
      "@boundary/config": path.resolve(__dirname, "packages/config/src/index.ts"),
      "@boundary/policy": path.resolve(__dirname, "packages/policy/src/index.ts"),
      "@boundary/identity": path.resolve(__dirname, "packages/identity/src/index.ts"),
      "@boundary/database": path.resolve(__dirname, "packages/database/src/index.ts"),
      "@boundary/capabilities": path.resolve(__dirname, "packages/capabilities/src/index.ts"),
      "@boundary/approvals": path.resolve(__dirname, "packages/approvals/src/index.ts"),
      "@boundary/connectors": path.resolve(__dirname, "packages/connectors/src/index.ts"),
      "@boundary/execution": path.resolve(__dirname, "packages/execution/src/index.ts"),
      "@boundary/audit": path.resolve(__dirname, "packages/audit/src/index.ts"),
      "@boundary/sdk-ts": path.resolve(__dirname, "packages/sdk-ts/src/index.ts")
    }
  }
});
