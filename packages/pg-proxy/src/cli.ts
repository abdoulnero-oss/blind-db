#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createBlindPgProxy, type ProxyAuditEvent } from "./index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PROXY_HOST = process.env["PROXY_HOST"] ?? "127.0.0.1";
const PROXY_PORT = Number.parseInt(process.env["PROXY_PORT"] ?? "5433", 10);
const DATABASE_URL = process.env["DATABASE_URL"]?.trim() || undefined;
const SQLITE_PATH =
  process.env["BLIND_DB_SQLITE_PATH"] ??
  path.resolve(__dirname, "../../../apps/server/data/blind-cloud.sqlite");
const AUDIT_SERVER_URL = process.env["AUDIT_SERVER_URL"]?.trim() || "http://localhost:4000";

function forwardAuditEvent(event: ProxyAuditEvent): void {
  if (!AUDIT_SERVER_URL) return;
  void fetch(`${AUDIT_SERVER_URL}/api/audit/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      type: event.type,
      tenantId: event.tenantId,
      source: "pg-wire-proxy",
      operation: event.operation,
      keyVersion: event.keyVersion,
      provider: event.provider,
      latencyMs: event.latencyMs,
      rowsAffected: event.rowsAffected,
      candidatesReceived: event.candidatesReceived,
      details: event.details,
    }),
  }).catch(() => {
    // Ignore when dashboard server is not running
  });
}

const proxy = createBlindPgProxy({
  host: PROXY_HOST,
  port: PROXY_PORT,
  ...(DATABASE_URL ? { databaseUrl: DATABASE_URL } : { sqlitePath: SQLITE_PATH }),
  onAuditEvent: forwardAuditEvent,
});

const info = await proxy.start();
console.log(
  `[blind-db-proxy] PostgreSQL Wire Protocol v3 Proxy listening on ${info.host}:${info.port}`,
);
console.log(
  `[blind-db-proxy] Upstream blind store : ${
    DATABASE_URL ? "PostgreSQL 16 (DATABASE_URL + GIN)" : `SQLite (${SQLITE_PATH})`
  }`,
);
console.log(
  `[blind-db-proxy] Connect with : psql -h ${info.host} -p ${info.port} -d banque_a`,
);

const shutdown = (): void => {
  void proxy.stop().finally(() => process.exit(0));
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
