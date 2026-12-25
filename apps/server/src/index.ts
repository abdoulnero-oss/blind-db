import path from "node:path";
import { fileURLToPath } from "node:url";
import { createBlindServerApp } from "./app.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = Number.parseInt(process.env["PORT"] ?? "4000", 10);
const HOST = process.env["HOST"] ?? "0.0.0.0";
const DATABASE_URL = process.env["DATABASE_URL"]?.trim() || undefined;
const SQLITE_PATH =
  process.env["BLIND_DB_SQLITE_PATH"] ??
  path.resolve(__dirname, "../data/blind-cloud.sqlite");
const WEB_DIST_DIR = path.resolve(__dirname, "../../web/dist");

const { app, store } = createBlindServerApp({
  ...(DATABASE_URL ? { databaseUrl: DATABASE_URL } : { sqlitePath: SQLITE_PATH }),
  staticWebDistDir: WEB_DIST_DIR,
});

await store.init();

const server = app.listen(PORT, HOST, () => {
  console.log(
    `[blind-db-server] Untrusted Blind Cloud Server listening on http://localhost:${PORT}`,
  );
  console.log(
    `[blind-db-server] Storage engine : ${
      store.engine === "postgres"
        ? "PostgreSQL 16 (DATABASE_URL + GIN TEXT[])"
        : `SQLite (${SQLITE_PATH})`
    }`,
  );
  console.log(`[blind-db-server] Keys on server : 0 (Zero-Trust enforced)`);
});

const shutdown = (): void => {
  server.close(() => {
    void store.close().finally(() => {
      process.exit(0);
    });
  });
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

export { createBlindServerApp } from "./app.js";
export { BlindSqliteStore } from "./store.js";
export { BlindPostgresStore } from "./pg-store.js";
export { KmsAuditEngine, scrubAuditText, probeTcpProxyStatus } from "./audit.js";
export type {
  AuditDashboardSnapshot,
  AuditEventType,
  ScrubbedAuditEvent,
  TenantAuditCounters,
} from "./audit.js";
export type {
  BlindNetworkLogEntry,
  BlindQueryInput,
  BlindStorageBackend,
  KeyVersionStat,
  StoredEncryptedRow,
} from "./storage-types.js";
