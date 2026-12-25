import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const vitestBin = path.join(rootDir, "node_modules", ".bin", "vitest");
if (fs.existsSync(vitestBin)) {
  execFileSync(vitestBin, ["run"], { cwd: rootDir, stdio: "inherit" });
  process.exit(0);
}

// Offline execution via Node 22 `node --test` + `tsx` + Vitest-compatible shim
await import("./build.mjs");

function findTsxLoader() {
  const candidates = [
    path.join(rootDir, "node_modules", "tsx", "dist", "loader.mjs"),
    path.resolve(rootDir, "..", "pg-sandbox-mcp", "node_modules", "tsx", "dist", "loader.mjs"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error("tsx loader not found.");
}

const tsxLoader = findTsxLoader();
const vitestLoader = path.join(rootDir, "scripts/vitest-loader.mjs");
const testFiles = [
  path.join(rootDir, "packages/crypto/tests/crypto.test.ts"),
  path.join(rootDir, "packages/pg-sdk/tests/pg-sdk.test.ts"),
  path.join(rootDir, "packages/pg-proxy/tests/pg-proxy.test.ts"),
  path.join(rootDir, "apps/server/tests/blind-server.test.ts"),
];

execFileSync(
  process.execPath,
  [
    "--no-warnings",
    "--import",
    tsxLoader,
    "--import",
    vitestLoader,
    "--test",
    ...testFiles,
  ],
  { cwd: rootDir, stdio: "inherit" },
);
