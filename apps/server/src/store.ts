import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import {
  type BlindNetworkLogEntry,
  type BlindQueryInput,
  type BlindStorageBackend,
  type KeyVersionStat,
  type RawSqlDumpResult,
  type StoredEncryptedRow,
  type VersionedPredicateInput,
  buildRawSqlDump,
  serverMatchesBloomHex,
} from "./storage-types.js";

export type {
  BlindNetworkLogEntry,
  BlindQueryInput,
  BlindStorageBackend,
  KeyVersionStat,
  RawSqlDumpResult,
  StoredEncryptedRow,
  VersionedPredicateInput,
} from "./storage-types.js";

/**
 * Zero-Trust SQLite storage engine for the untrusted cloud server (default fallback when `DATABASE_URL` is unset).
 * Persists ONLY ciphertext and opaque cryptographic index tokens across multiple tenants & key versions.
 */
export class BlindSqliteStore implements BlindStorageBackend {
  public readonly engine = "sqlite" as const;
  private readonly db: DatabaseSync;
  private readonly logs: BlindNetworkLogEntry[] = [];
  private readonly maxLogs = 60;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ":memory:") {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.initSchema();
  }

  public async init(): Promise<void> {
    // Schema already initialized synchronously in constructor
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS encrypted_rows (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL DEFAULT 'banque_a',
        key_version INTEGER NOT NULL DEFAULT 1,
        ciphertext_b64 TEXT NOT NULL,
        iv_b64 TEXT NOT NULL,
        auth_tag_b64 TEXT NOT NULL,
        blind_idx_ville TEXT NOT NULL,
        blind_idx_statut TEXT NOT NULL,
        bloom_hex TEXT NOT NULL,
        range_tokens_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);

    // Backwards-compatible migration if an existing Phase 1 SQLite file is opened
    const cols = this.db
      .prepare("PRAGMA table_info(encrypted_rows)")
      .all() as Array<{ name: string }>;
    const colNames = new Set(cols.map((c) => c.name));

    if (!colNames.has("tenant_id")) {
      this.db.exec(
        "ALTER TABLE encrypted_rows ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'banque_a';",
      );
    }
    if (!colNames.has("key_version")) {
      this.db.exec(
        "ALTER TABLE encrypted_rows ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;",
      );
    }

    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_blind_tenant_kv ON encrypted_rows (tenant_id, key_version);
      CREATE INDEX IF NOT EXISTS idx_blind_ville ON encrypted_rows (tenant_id, blind_idx_ville);
      CREATE INDEX IF NOT EXISTS idx_blind_statut ON encrypted_rows (tenant_id, blind_idx_statut);

      CREATE TABLE IF NOT EXISTS encrypted_range_index (
        token TEXT NOT NULL,
        row_id TEXT NOT NULL REFERENCES encrypted_rows(id) ON DELETE CASCADE,
        PRIMARY KEY (token, row_id)
      );

      CREATE INDEX IF NOT EXISTS idx_range_token ON encrypted_range_index (token);
    `);
  }

  private parseRangeTokens(row: StoredEncryptedRow): string[] {
    const rangeTokens = JSON.parse(row.range_tokens_json) as unknown;
    if (
      !Array.isArray(rangeTokens) ||
      !rangeTokens.every(
        (t) => typeof t === "string" && /^[0-9a-f]{16,64}$/i.test(t),
      )
    ) {
      throw new Error(
        "range_tokens_json must be a JSON array of opaque hex HMAC tokens.",
      );
    }
    return rangeTokens as string[];
  }

  public async insertEncryptedRow(row: StoredEncryptedRow): Promise<void> {
    const rangeTokens = this.parseRangeTokens(row);

    this.db.exec("BEGIN");
    try {
      this.db
        .prepare("DELETE FROM encrypted_range_index WHERE row_id = ?")
        .run(row.id);

      this.db
        .prepare(
          `INSERT OR REPLACE INTO encrypted_rows (
             id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
             blind_idx_ville, blind_idx_statut, bloom_hex,
             range_tokens_json, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          row.id,
          row.tenant_id,
          row.key_version,
          row.ciphertext_b64,
          row.iv_b64,
          row.auth_tag_b64,
          row.blind_idx_ville,
          row.blind_idx_statut,
          row.bloom_hex,
          row.range_tokens_json,
          row.created_at,
        );

      const insertTokenStmt = this.db.prepare(
        "INSERT OR IGNORE INTO encrypted_range_index (token, row_id) VALUES (?, ?)",
      );
      for (const token of rangeTokens) {
        insertTokenStmt.run(token, row.id);
      }

      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async insertBatch(rows: readonly StoredEncryptedRow[]): Promise<void> {
    this.db.exec("BEGIN");
    try {
      const deleteTokensStmt = this.db.prepare(
        "DELETE FROM encrypted_range_index WHERE row_id = ?",
      );
      const insertRowStmt = this.db.prepare(
        `INSERT OR REPLACE INTO encrypted_rows (
           id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
           blind_idx_ville, blind_idx_statut, bloom_hex,
           range_tokens_json, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const insertTokenStmt = this.db.prepare(
        "INSERT OR IGNORE INTO encrypted_range_index (token, row_id) VALUES (?, ?)",
      );

      for (const row of rows) {
        const rangeTokens = this.parseRangeTokens(row);
        deleteTokensStmt.run(row.id);
        insertRowStmt.run(
          row.id,
          row.tenant_id,
          row.key_version,
          row.ciphertext_b64,
          row.iv_b64,
          row.auth_tag_b64,
          row.blind_idx_ville,
          row.blind_idx_statut,
          row.bloom_hex,
          row.range_tokens_json,
          row.created_at,
        );
        for (const token of rangeTokens) {
          insertTokenStmt.run(token, row.id);
        }
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async updateRotatedBatch(
    rows: readonly StoredEncryptedRow[],
  ): Promise<number> {
    await this.insertBatch(rows);
    return rows.length;
  }

  private runSingleBundleSync(
    tenantId: string | undefined,
    bundle: VersionedPredicateInput | null,
    legacyQuery: BlindQueryInput,
  ): { rows: StoredEncryptedRow[]; plan: string } {
    const ville = bundle ? bundle.blind_idx_ville : legacyQuery.blind_idx_ville;
    const statut = bundle ? bundle.blind_idx_statut : legacyQuery.blind_idx_statut;
    const bloom = bundle ? bundle.bloom_mask_hex : legacyQuery.bloom_mask_hex;
    const rangeTokens = bundle ? bundle.range_tokens : legacyQuery.range_tokens;

    if (rangeTokens !== undefined && rangeTokens.length === 0) {
      return {
        rows: [],
        plan: "Empty dyadic token cover -> 0 candidate rows",
      };
    }

    const sqlClauses: string[] = [];
    const params: unknown[] = [];
    const planParts: string[] = [];

    if (tenantId) {
      sqlClauses.push("r.tenant_id = ?");
      params.push(tenantId);
      planParts.push(`tenant=${tenantId}`);
    }

    if (bundle) {
      sqlClauses.push("r.key_version = ?");
      params.push(bundle.key_version);
      planParts.push(`v${bundle.key_version}`);
    }

    if (ville) {
      sqlClauses.push("r.blind_idx_ville = ?");
      params.push(ville);
      planParts.push(`idx_ville=${ville.slice(0, 10)}…`);
    }

    if (statut) {
      sqlClauses.push("r.blind_idx_statut = ?");
      params.push(statut);
      planParts.push(`idx_statut=${statut.slice(0, 10)}…`);
    }

    if (rangeTokens && rangeTokens.length > 0) {
      const placeholders = rangeTokens.map(() => "?").join(", ");
      sqlClauses.push(
        `EXISTS (SELECT 1 FROM encrypted_range_index ri WHERE ri.row_id = r.id AND ri.token IN (${placeholders}))`,
      );
      params.push(...rangeTokens);
      planParts.push(`dyadic_range(${rangeTokens.length} jetons HMAC)`);
    }

    const whereSql =
      sqlClauses.length > 0 ? `WHERE ${sqlClauses.join(" AND ")}` : "";
    const stmt = this.db.prepare(
      `SELECT
         r.id, r.tenant_id, r.key_version, r.ciphertext_b64, r.iv_b64, r.auth_tag_b64,
         r.blind_idx_ville, r.blind_idx_statut, r.bloom_hex,
         r.range_tokens_json, r.created_at
       FROM encrypted_rows r
       ${whereSql}
       ORDER BY r.created_at DESC`,
    );

    let candidates = stmt.all(...params) as unknown as StoredEncryptedRow[];

    if (bloom) {
      const mask = bloom.toLowerCase();
      candidates = candidates.filter((row) =>
        serverMatchesBloomHex(row.bloom_hex, mask),
      );
      planParts.push(`bloom256=${mask.slice(0, 10)}…`);
    }

    return {
      rows: candidates,
      plan:
        planParts.length > 0
          ? planParts.join(" AND ")
          : "Full encrypted table scan",
    };
  }

  public async executeBlindQuery(query: BlindQueryInput): Promise<{
    rows: StoredEncryptedRow[];
    serverExecMs: number;
    blindExecutionPlan: string;
  }> {
    const t0 = performance.now();

    if (query.versioned_predicates && query.versioned_predicates.length > 0) {
      const seen = new Map<string, StoredEncryptedRow>();
      const plans: string[] = [];
      for (const bundle of query.versioned_predicates) {
        const res = this.runSingleBundleSync(query.tenant_id, bundle, query);
        plans.push(`(${res.plan})`);
        for (const r of res.rows) {
          seen.set(r.id, r);
        }
      }
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
      return {
        rows: Array.from(seen.values()),
        serverExecMs,
        blindExecutionPlan: `Multi-Version: ${plans.join(" OR ")}`,
      };
    }

    const res = this.runSingleBundleSync(query.tenant_id, null, query);
    const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
    return {
      rows: res.rows,
      serverExecMs,
      blindExecutionPlan: res.plan,
    };
  }

  public async listAllEncryptedRows(
    tenantId?: string,
  ): Promise<StoredEncryptedRow[]> {
    if (tenantId) {
      return this.db
        .prepare(
          `SELECT
             id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
             blind_idx_ville, blind_idx_statut, bloom_hex,
             range_tokens_json, created_at
           FROM encrypted_rows
           WHERE tenant_id = ?
           ORDER BY created_at DESC`,
        )
        .all(tenantId) as unknown as StoredEncryptedRow[];
    }
    return this.db
      .prepare(
        `SELECT
           id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
           blind_idx_ville, blind_idx_statut, bloom_hex,
           range_tokens_json, created_at
         FROM encrypted_rows
         ORDER BY created_at DESC`,
      )
      .all() as unknown as StoredEncryptedRow[];
  }

  public async countRows(tenantId?: string): Promise<number> {
    const row = (
      tenantId
        ? this.db
            .prepare(
              "SELECT COUNT(*) AS cnt FROM encrypted_rows WHERE tenant_id = ?",
            )
            .get(tenantId)
        : this.db.prepare("SELECT COUNT(*) AS cnt FROM encrypted_rows").get()
    ) as { cnt?: number | bigint } | undefined;
    return Number(row?.cnt ?? 0);
  }

  public async getKeyVersionStats(tenantId?: string): Promise<KeyVersionStat[]> {
    const rows = (
      tenantId
        ? this.db
            .prepare(
              `SELECT tenant_id, key_version, COUNT(*) AS cnt
               FROM encrypted_rows WHERE tenant_id = ?
               GROUP BY tenant_id, key_version
               ORDER BY tenant_id, key_version`,
            )
            .all(tenantId)
        : this.db
            .prepare(
              `SELECT tenant_id, key_version, COUNT(*) AS cnt
               FROM encrypted_rows
               GROUP BY tenant_id, key_version
               ORDER BY tenant_id, key_version`,
            )
            .all()
    ) as Array<{ tenant_id: string; key_version: number; cnt: number | bigint }>;

    return rows.map((r) => ({
      tenant_id: r.tenant_id,
      key_version: Number(r.key_version),
      count: Number(r.cnt),
    }));
  }

  public async clearAll(tenantId?: string): Promise<void> {
    if (tenantId) {
      this.db
        .prepare("DELETE FROM encrypted_rows WHERE tenant_id = ?")
        .run(tenantId);
      return;
    }
    this.db.exec("DELETE FROM encrypted_range_index; DELETE FROM encrypted_rows;");
  }

  /**
   * Simulate swapping ciphertexts between two stored rows on the compromised server
   * to demonstrate AAD (`table:rowId:tenantId:keyVersion`) tamper detection.
   */
  public tamperSwapTwoRows(idA: string, idB: string): void {
    const rowA = this.db
      .prepare(
        "SELECT ciphertext_b64, iv_b64, auth_tag_b64 FROM encrypted_rows WHERE id = ?",
      )
      .get(idA) as
      | { ciphertext_b64: string; iv_b64: string; auth_tag_b64: string }
      | undefined;
    const rowB = this.db
      .prepare(
        "SELECT ciphertext_b64, iv_b64, auth_tag_b64 FROM encrypted_rows WHERE id = ?",
      )
      .get(idB) as
      | { ciphertext_b64: string; iv_b64: string; auth_tag_b64: string }
      | undefined;

    if (!rowA || !rowB) {
      throw new Error(
        "Both row IDs must exist to simulate a row-swap attack.",
      );
    }

    const update = this.db.prepare(
      "UPDATE encrypted_rows SET ciphertext_b64 = ?, iv_b64 = ?, auth_tag_b64 = ? WHERE id = ?",
    );
    this.db.exec("BEGIN");
    update.run(rowB.ciphertext_b64, rowB.iv_b64, rowB.auth_tag_b64, idA);
    update.run(rowA.ciphertext_b64, rowA.iv_b64, rowA.auth_tag_b64, idB);
    this.db.exec("COMMIT");
  }

  public async generateRawSqlDump(): Promise<RawSqlDumpResult> {
    const rows = await this.listAllEncryptedRows();
    return buildRawSqlDump(rows, "SQLite WAL Snapshot");
  }

  public recordLog(
    entry: Omit<BlindNetworkLogEntry, "id" | "timestamp">,
  ): BlindNetworkLogEntry {
    const full: BlindNetworkLogEntry = {
      id: `log_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      ...entry,
    };
    this.logs.unshift(full);
    if (this.logs.length > this.maxLogs) {
      this.logs.length = this.maxLogs;
    }
    return full;
  }

  public getLogs(): BlindNetworkLogEntry[] {
    return [...this.logs];
  }

  public async close(): Promise<void> {
    this.db.close();
  }
}
