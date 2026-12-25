import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import cors from "cors";
import express, { type ExpressApp } from "express";
import {
  type IncomingAuditEventInput,
  KmsAuditEngine,
  probeTcpProxyStatus,
} from "./audit.js";
import { BlindPostgresStore } from "./pg-store.js";
import type {
  BlindQueryInput,
  BlindStorageBackend,
  StoredEncryptedRow,
  VersionedPredicateInput,
} from "./storage-types.js";
import { BlindSqliteStore } from "./store.js";

/**
 * Forbidden field names that must NEVER reach the blind cloud server.
 * Enforces Zero-Trust separation at the HTTP boundary.
 */
const FORBIDDEN_PLAINTEXT_OR_KEY_FIELDS = new Set([
  "key",
  "masterKey",
  "master_key",
  "dek",
  "kek",
  "plainDek",
  "kEnc",
  "kIdx",
  "kRange",
  "k_enc",
  "k_idx",
  "k_range",
  "secret",
  "plaintext",
  "sql",
  "titulaire",
  "nom",
  "ville",
  "statut",
  "solde",
  "libelle",
  "numeroCompte",
  "mot_cle",
]);

function assertZeroTrustPayload(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("Payload JSON objet attendu.");
  }

  const obj = body as Record<string, unknown>;
  for (const field of Object.keys(obj)) {
    if (FORBIDDEN_PLAINTEXT_OR_KEY_FIELDS.has(field)) {
      throw new Error(
        `Violation Zero-Trust : le champ en clair ou sensible "${field}" est strictement interdit sur le serveur aveugle.`,
      );
    }
  }
  return obj;
}

function validateTenantId(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") {
    return "banque_a";
  }
  if (typeof raw !== "string" || !/^[a-z0-9_-]{1,48}$/i.test(raw.trim())) {
    throw new Error("tenant_id invalide (alphanumérique, tirets et underscores uniquement).");
  }
  return raw.trim();
}

function validateKeyVersion(raw: unknown): number {
  if (raw === undefined || raw === null) {
    return 1;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 100000) {
    throw new Error("key_version doit être un entier positif >= 1.");
  }
  return n;
}

function validateEncryptedRow(raw: unknown): StoredEncryptedRow {
  const obj = assertZeroTrustPayload(raw);

  const requiredStrings = [
    "id",
    "ciphertext_b64",
    "iv_b64",
    "auth_tag_b64",
    "blind_idx_ville",
    "blind_idx_statut",
    "bloom_hex",
    "range_tokens_json",
  ] as const;

  for (const key of requiredStrings) {
    if (
      typeof obj[key] !== "string" ||
      (obj[key] as string).trim().length === 0
    ) {
      throw new Error(`Champ chiffré obligatoire manquant ou invalide : "${key}".`);
    }
  }

  if (!/^[0-9a-f]{64}$/i.test(obj["blind_idx_ville"] as string)) {
    throw new Error(
      "blind_idx_ville doit être un HMAC-SHA256 hexadécimal de 64 caractères.",
    );
  }
  if (!/^[0-9a-f]{64}$/i.test(obj["blind_idx_statut"] as string)) {
    throw new Error(
      "blind_idx_statut doit être un HMAC-SHA256 hexadécimal de 64 caractères.",
    );
  }
  if (!/^[0-9a-f]{64}$/i.test(obj["bloom_hex"] as string)) {
    throw new Error(
      "bloom_hex doit être un filtre de Bloom chiffré de 256 bits (64 caractères hex).",
    );
  }

  return {
    id: (obj["id"] as string).trim(),
    tenant_id: validateTenantId(obj["tenant_id"]),
    key_version: validateKeyVersion(obj["key_version"]),
    ciphertext_b64: obj["ciphertext_b64"] as string,
    iv_b64: obj["iv_b64"] as string,
    auth_tag_b64: obj["auth_tag_b64"] as string,
    blind_idx_ville: (obj["blind_idx_ville"] as string).toLowerCase(),
    blind_idx_statut: (obj["blind_idx_statut"] as string).toLowerCase(),
    bloom_hex: (obj["bloom_hex"] as string).toLowerCase(),
    range_tokens_json: obj["range_tokens_json"] as string,
    created_at:
      typeof obj["created_at"] === "string" && obj["created_at"]
        ? (obj["created_at"] as string)
        : new Date().toISOString(),
  };
}

function validatePredicateFields(
  obj: Record<string, unknown>,
): Omit<VersionedPredicateInput, "key_version"> {
  const out: Omit<VersionedPredicateInput, "key_version"> = {};

  if (obj["blind_idx_ville"] !== undefined) {
    if (
      typeof obj["blind_idx_ville"] !== "string" ||
      !/^[0-9a-f]{64}$/i.test(obj["blind_idx_ville"])
    ) {
      throw new Error("blind_idx_ville invalide (attendu : 64 caractères hex).");
    }
    out.blind_idx_ville = obj["blind_idx_ville"].toLowerCase();
  }

  if (obj["blind_idx_statut"] !== undefined) {
    if (
      typeof obj["blind_idx_statut"] !== "string" ||
      !/^[0-9a-f]{64}$/i.test(obj["blind_idx_statut"])
    ) {
      throw new Error("blind_idx_statut invalide (attendu : 64 caractères hex).");
    }
    out.blind_idx_statut = obj["blind_idx_statut"].toLowerCase();
  }

  if (obj["bloom_mask_hex"] !== undefined) {
    if (
      typeof obj["bloom_mask_hex"] !== "string" ||
      !/^[0-9a-f]{64}$/i.test(obj["bloom_mask_hex"])
    ) {
      throw new Error(
        "bloom_mask_hex invalide (attendu : masque 256 bits / 64 hex).",
      );
    }
    out.bloom_mask_hex = obj["bloom_mask_hex"].toLowerCase();
  }

  if (obj["range_tokens"] !== undefined) {
    if (
      !Array.isArray(obj["range_tokens"]) ||
      !obj["range_tokens"].every(
        (t) => typeof t === "string" && /^[0-9a-f]{16,64}$/i.test(t),
      )
    ) {
      throw new Error(
        "range_tokens doit être un tableau de jetons HMAC hexadécimaux opaques.",
      );
    }
    out.range_tokens = (obj["range_tokens"] as string[]).map((t) =>
      t.toLowerCase(),
    );
  }

  return out;
}

function validateBlindQuery(raw: unknown): BlindQueryInput {
  const obj = assertZeroTrustPayload(raw);
  const topPredicates = validatePredicateFields(obj);

  const query: BlindQueryInput = {
    table:
      typeof obj["table"] === "string" ? (obj["table"] as string) : "comptes",
    ...(obj["tenant_id"] !== undefined
      ? { tenant_id: validateTenantId(obj["tenant_id"]) }
      : {}),
    ...topPredicates,
  };

  if (obj["versioned_predicates"] !== undefined) {
    if (!Array.isArray(obj["versioned_predicates"])) {
      throw new Error("versioned_predicates doit être un tableau.");
    }
    query.versioned_predicates = obj["versioned_predicates"].map((item) => {
      const bundleObj = assertZeroTrustPayload(item);
      return {
        key_version: validateKeyVersion(bundleObj["key_version"]),
        ...validatePredicateFields(bundleObj),
      };
    });
  }

  return query;
}

export interface BlindServerOptions {
  /** Optional PostgreSQL 16 connection string. When set, uses `BlindPostgresStore` with GIN indexes. */
  databaseUrl?: string;
  /** SQLite fallback path when `databaseUrl` is unset (zero regression). */
  sqlitePath?: string;
  /** Optional injected custom backend. */
  store?: BlindStorageBackend;
  /** Optional shared KMS audit engine. */
  audit?: KmsAuditEngine;
  /** TCP Wire Proxy host/port probed for observability dashboard (default 127.0.0.1:5433). */
  proxyHost?: string;
  proxyPort?: number;
  staticWebDistDir?: string;
}

export function createBlindServerApp(options: BlindServerOptions): {
  app: ExpressApp;
  store: BlindStorageBackend;
  audit: KmsAuditEngine;
} {
  const store: BlindStorageBackend =
    options.store ??
    (options.databaseUrl
      ? new BlindPostgresStore(options.databaseUrl)
      : new BlindSqliteStore(options.sqlitePath ?? ":memory:"));
  const audit = options.audit ?? new KmsAuditEngine();
  const proxyHost = options.proxyHost ?? process.env["PROXY_HOST"] ?? "127.0.0.1";
  const proxyPort =
    options.proxyPort ?? Number.parseInt(process.env["PROXY_PORT"] ?? "5433", 10);

  const app = express();

  app.use(cors());
  app.use(express.json({ limit: "6mb" }));

  app.get("/favicon.ico", (_req, res) => {
    res.status(204).send("");
  });

  // Health & Zero-Trust status (verifies server, storage engine PostgreSQL/SQLite, and TCP wire proxy)
  app.get("/api/health", async (_req, res) => {
    const t0 = performance.now();
    try {
      const [totalEncryptedRows, keyVersionStats, proxyStatus] =
        await Promise.all([
          store.countRows(),
          store.getKeyVersionStats(),
          probeTcpProxyStatus(proxyHost, proxyPort, store.engine),
        ]);
      const checkLatencyMs = Math.round((performance.now() - t0) * 1000) / 1000;

      res.json({
        status: "ok",
        service: "blind-db-untrusted-cloud",
        uptimeSeconds: Math.round(process.uptime()),
        keysHeldByServer: 0,
        storage: {
          status: "connected",
          engine: store.engine,
          totalEncryptedRows,
          keyVersionStats,
        },
        proxy: {
          status: proxyStatus.online ? "online" : "offline",
          host: proxyStatus.host,
          port: proxyStatus.port,
          protocol: proxyStatus.protocol,
        },
        // Backwards-compatible top-level aliases
        storageEngine: store.engine,
        totalEncryptedRows,
        keyVersionStats,
        checkLatencyMs,
      });
    } catch (error: unknown) {
      res.status(503).json({
        status: "degraded",
        service: "blind-db-untrusted-cloud",
        storage: {
          status: "error",
          engine: store.engine,
        },
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Live server view (ciphertext rows + key versions + network logs) for the right-hand untrusted panel
  app.get("/api/state", async (req, res) => {
    try {
      const rawTenant = req.query?.["tenant_id"];
      const tenantFilter =
        typeof rawTenant === "string" && rawTenant.trim().length > 0
          ? validateTenantId(rawTenant)
          : undefined;

      const [rows, totalRowsAllTenants, keyVersionStats] = await Promise.all([
        store.listAllEncryptedRows(tenantFilter),
        store.countRows(),
        store.getKeyVersionStats(),
      ]);

      res.json({
        storageEngine: store.engine,
        keysHeldByServer: 0,
        totalRows: rows.length,
        totalRowsAllTenants,
        keyVersionStats,
        rows,
        networkLogs: store.getLogs(),
      });
    } catch (error: unknown) {
      res.status(400).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // KMS & Zero-Trust Audit Observability Dashboard endpoint
  app.get("/api/audit", async (_req, res) => {
    try {
      const proxyStatus = await probeTcpProxyStatus(
        proxyHost,
        proxyPort,
        store.engine,
      );
      res.json(audit.getSnapshot(store.engine, proxyStatus));
    } catch (error: unknown) {
      res.status(500).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Ingest structured KMS / Proxy / Isolation audit events (mandatory PII scrubbing applied)
  app.post("/api/audit/events", (req, res) => {
    try {
      if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
        res.status(400).json({ error: "Objet événement d'audit JSON attendu." });
        return;
      }
      const recorded = audit.record(req.body as IncomingAuditEventInput);
      res.status(201).json({ recorded: true, event: recorded });
    } catch (error: unknown) {
      res.status(400).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Export scrubbed audit log as downloadable JSON bundle
  app.get("/api/audit/export", async (_req, res) => {
    try {
      const proxyStatus = await probeTcpProxyStatus(
        proxyHost,
        proxyPort,
        store.engine,
      );
      const snapshot = audit.getSnapshot(store.engine, proxyStatus);
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="blind-db-audit-log.json"',
      );
      res.send(JSON.stringify(snapshot, null, 2));
    } catch (error: unknown) {
      res.status(500).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Store a single already-encrypted row
  app.post("/api/rows", async (req, res) => {
    const t0 = performance.now();
    try {
      const row = validateEncryptedRow(req.body);
      await store.insertEncryptedRow(row);
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
      const tokenCount = (JSON.parse(row.range_tokens_json) as unknown[]).length;

      const auditEntry = store.recordLog({
        endpoint: "POST /api/rows",
        serverExecMs,
        matchedCount: 1,
        receivedPayload: req.body,
        blindExecutionPlan: `INSERT [${row.tenant_id} v${row.key_version}] id=${row.id} (${row.ciphertext_b64.length} B64 chars + ${tokenCount} range tokens)`,
      });

      res.status(201).json({
        stored: true,
        id: row.id,
        tenant_id: row.tenant_id,
        key_version: row.key_version,
        serverExecMs,
        totalRows: await store.countRows(),
        auditEntry,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      res.status(400).json({ error: message });
    }
  });

  // Store a batch of already-encrypted rows (client-side seeding)
  app.post("/api/rows/batch", async (req, res) => {
    const t0 = performance.now();
    try {
      const body = assertZeroTrustPayload(req.body);
      if (!Array.isArray(body["rows"])) {
        throw new Error('Tableau "rows" chiffré attendu.');
      }
      const validated = body["rows"].map(validateEncryptedRow);
      await store.insertBatch(validated);
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;

      const sampleFirst = validated[0];
      const auditEntry = store.recordLog({
        endpoint: "POST /api/rows/batch",
        serverExecMs,
        matchedCount: validated.length,
        receivedPayload: {
          batchSize: validated.length,
          tenant_id: sampleFirst?.tenant_id ?? null,
          key_version: sampleFirst?.key_version ?? null,
          sampleEncryptedRow0: sampleFirst
            ? {
                id: sampleFirst.id,
                tenant_id: sampleFirst.tenant_id,
                key_version: sampleFirst.key_version,
                ciphertext_b64: `${sampleFirst.ciphertext_b64.slice(0, 36)}...`,
                iv_b64: sampleFirst.iv_b64,
                auth_tag_b64: sampleFirst.auth_tag_b64,
                blind_idx_ville: sampleFirst.blind_idx_ville,
                blind_idx_statut: sampleFirst.blind_idx_statut,
                bloom_hex: sampleFirst.bloom_hex,
                range_tokens_count: (
                  JSON.parse(sampleFirst.range_tokens_json) as unknown[]
                ).length,
              }
            : null,
        },
        blindExecutionPlan: `BATCH INSERT ${validated.length} client-encrypted rows (${store.engine.toUpperCase()})`,
      });

      res.status(201).json({
        stored: true,
        insertedCount: validated.length,
        serverExecMs,
        totalRows: await store.countRows(),
        auditEntry,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      res.status(400).json({ error: message });
    }
  });

  // Progressive key rotation batch update (client decrypts vN -> re-encrypts v(N+1) -> pushes opaque batch)
  app.post("/api/rows/rotate-batch", async (req, res) => {
    const t0 = performance.now();
    try {
      const body = assertZeroTrustPayload(req.body);
      if (!Array.isArray(body["rows"])) {
        throw new Error('Tableau "rows" rechiffré attendu.');
      }
      const validated = body["rows"].map(validateEncryptedRow);
      const updatedCount = await store.updateRotatedBatch(validated);
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
      const first = validated[0];

      const auditEntry = store.recordLog({
        endpoint: "POST /api/rows/rotate-batch",
        serverExecMs,
        matchedCount: updatedCount,
        receivedPayload: {
          rotatedBatchSize: updatedCount,
          tenant_id: first?.tenant_id ?? null,
          new_key_version: first?.key_version ?? null,
          rowIds: validated.map((r) => r.id),
        },
        blindExecutionPlan: `KEY ROTATION BATCH: ${updatedCount} blobs rechiffrés -> ${first?.tenant_id ?? "?"} v${first?.key_version ?? "?"} (0 clé reçue)`,
      });

      audit.record({
        type: "KMS_KEY_ROTATION",
        tenantId: first?.tenant_id ?? "banque_a",
        source: "blind-server",
        toVersion: first?.key_version,
        rowsAffected: updatedCount,
        latencyMs: serverExecMs,
        details: `Lot de rotation persisté sur ${store.engine.toUpperCase()} : ${updatedCount} blob(s) -> v${first?.key_version ?? "?"}`,
      });

      res.json({
        rotated: true,
        updatedCount,
        serverExecMs,
        keyVersionStats: await store.getKeyVersionStats(),
        auditEntry,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      res.status(400).json({ error: message });
    }
  });

  // Execute a blind query using ONLY opaque HMAC, Bloom, and dyadic range tokens
  app.post("/api/query", async (req, res) => {
    try {
      const blindQuery = validateBlindQuery(req.body);
      const { rows, serverExecMs, blindExecutionPlan } =
        await store.executeBlindQuery(blindQuery);

      const auditEntry = store.recordLog({
        endpoint: "POST /api/query",
        serverExecMs,
        matchedCount: rows.length,
        receivedPayload: req.body,
        blindExecutionPlan,
      });

      audit.record({
        type: "BLIND_QUERY_EXEC",
        tenantId: blindQuery.tenant_id ?? "banque_a",
        source: "blind-server",
        operation: "SELECT",
        latencyMs: serverExecMs,
        rowsAffected: rows.length,
        details: `Requête aveugle exécutée (${store.engine.toUpperCase()}) : ${rows.length} candidat(s) chiffré(s) retourné(s)`,
      });

      res.json({
        rows,
        serverExecMs,
        totalStoredRows: await store.countRows(blindQuery.tenant_id),
        blindExecutionPlan,
        receivedPayloadLog: auditEntry,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      res.status(400).json({ error: message });
    }
  });

  // Simulate a server breach / stolen raw DB dump
  app.get("/api/raw-dump", async (_req, res) => {
    try {
      const t0 = performance.now();
      const dump = await store.generateRawSqlDump();
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;

      store.recordLog({
        endpoint: "GET /api/raw-dump",
        serverExecMs,
        matchedCount: dump.totalRows,
        receivedPayload: {
          attackerAction: `EXFILTRATE_FULL_${store.engine.toUpperCase()}_DATABASE`,
        },
        blindExecutionPlan: `Full table dump exfiltrated (${dump.totalRows} blobs, ${dump.readableRecordsExtracted} readable records)`,
      });

      audit.record({
        type: "BREACH_DUMP_SIMULATED",
        tenantId: "banque_a",
        source: "blind-server",
        rowsAffected: dump.totalRows,
        latencyMs: serverExecMs,
        details: `Simulation dump SQL (${store.engine.toUpperCase()}) : ${dump.readableRecordsExtracted} / ${dump.totalRows} enregistrements lisibles`,
      });

      res.json({
        breachSimulatedAt: new Date().toISOString(),
        storageEngine: store.engine,
        serverExecMs,
        keysFoundOnServer: 0,
        ...dump,
      });
    } catch (error: unknown) {
      res.status(500).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Clear stored ciphertexts (all or per tenant)
  app.delete("/api/rows", async (req, res) => {
    try {
      const t0 = performance.now();
      const rawTenant = req.query?.["tenant_id"];
      const tenantFilter =
        typeof rawTenant === "string" && rawTenant.trim().length > 0
          ? validateTenantId(rawTenant)
          : undefined;
      await store.clearAll(tenantFilter);
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
      store.recordLog({
        endpoint: "DELETE /api/rows",
        serverExecMs,
        matchedCount: 0,
        receivedPayload: {
          action: "TRUNCATE_ENCRYPTED_ROWS",
          tenant_id: tenantFilter ?? "ALL",
        },
        blindExecutionPlan: tenantFilter
          ? `Cleared encrypted_rows for tenant=${tenantFilter}`
          : "Cleared all encrypted_rows",
      });
      res.json({ cleared: true, totalRows: await store.countRows() });
    } catch (error: unknown) {
      res.status(400).json({
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  // Optional static serving of built apps/web/dist for single-port production/preview mode
  if (options.staticWebDistDir && fs.existsSync(options.staticWebDistDir)) {
    app.use(express.static(options.staticWebDistDir));
    app.get("/", (_req, res) => {
      res.sendFile(path.join(options.staticWebDistDir!, "index.html"));
    });
  }

  return { app, store, audit };
}
