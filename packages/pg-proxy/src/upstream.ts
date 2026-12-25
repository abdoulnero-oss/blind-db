import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Pool } from "pg";
import {
  type EncryptedQueryPayload,
  type EncryptedRowRecord,
  type VersionedBlindPredicateTokens,
  matchesBloomMaskHex,
} from "@blind-db/crypto";

export interface ProxyUpstreamStore {
  readonly engine: "sqlite" | "postgres";
  init(): Promise<void>;
  insertEncryptedRow(row: EncryptedRowRecord): Promise<void>;
  executeBlindQuery(query: EncryptedQueryPayload): Promise<{
    rows: EncryptedRowRecord[];
    serverExecMs: number;
  }>;
  listAllEncryptedRows(tenantId?: string): Promise<EncryptedRowRecord[]>;
  close(): Promise<void>;
}

/**
 * Upstream SQLite blind store sharing the exact same schema as `@blind-db/server`
 * (`encrypted_rows` + `encrypted_range_index`). Stores ZERO plaintext and ZERO keys.
 */
export class ProxySqliteUpstream implements ProxyUpstreamStore {
  public readonly engine = "sqlite" as const;
  private readonly db: DatabaseSync;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ":memory:") {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.initSync();
  }

  private initSync(): void {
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

  public async init(): Promise<void> {
    // Already initialized synchronously
  }

  public async insertEncryptedRow(row: EncryptedRowRecord): Promise<void> {
    const tokens = JSON.parse(row.range_tokens_json) as string[];
    this.db.exec("BEGIN");
    try {
      this.db
        .prepare("DELETE FROM encrypted_range_index WHERE row_id = ?")
        .run(row.id);

      this.db
        .prepare(
          `INSERT OR REPLACE INTO encrypted_rows (
             id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
             blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens_json, created_at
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

      const insTok = this.db.prepare(
        "INSERT OR IGNORE INTO encrypted_range_index (token, row_id) VALUES (?, ?)",
      );
      for (const t of tokens) {
        insTok.run(t, row.id);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  private querySingleBundle(
    tenantId: string,
    bundle: VersionedBlindPredicateTokens | null,
    legacy: EncryptedQueryPayload,
  ): EncryptedRowRecord[] {
    const ville = bundle ? bundle.blind_idx_ville : legacy.blind_idx_ville;
    const statut = bundle ? bundle.blind_idx_statut : legacy.blind_idx_statut;
    const bloom = bundle ? bundle.bloom_mask_hex : legacy.bloom_mask_hex;
    const rangeTokens = bundle ? bundle.range_tokens : legacy.range_tokens;

    if (rangeTokens !== undefined && rangeTokens.length === 0) {
      return [];
    }

    const clauses: string[] = ["r.tenant_id = ?"];
    const params: (string | number)[] = [tenantId];

    if (bundle) {
      clauses.push("r.key_version = ?");
      params.push(bundle.key_version);
    }
    if (ville) {
      clauses.push("r.blind_idx_ville = ?");
      params.push(ville);
    }
    if (statut) {
      clauses.push("r.blind_idx_statut = ?");
      params.push(statut);
    }
    if (rangeTokens && rangeTokens.length > 0) {
      const ph = rangeTokens.map(() => "?").join(", ");
      clauses.push(
        `EXISTS (SELECT 1 FROM encrypted_range_index ri WHERE ri.row_id = r.id AND ri.token IN (${ph}))`,
      );
      params.push(...rangeTokens);
    }

    const stmt = this.db.prepare(
      `SELECT r.id, r.tenant_id, r.key_version, r.ciphertext_b64, r.iv_b64, r.auth_tag_b64,
              r.blind_idx_ville, r.blind_idx_statut, r.bloom_hex, r.range_tokens_json, r.created_at
       FROM encrypted_rows r
       WHERE ${clauses.join(" AND ")}`,
    );

    let candidates = stmt.all(...params) as unknown as EncryptedRowRecord[];
    if (bloom) {
      const mask = bloom.toLowerCase();
      candidates = candidates.filter((r) => matchesBloomMaskHex(r.bloom_hex, mask));
    }
    return candidates;
  }

  public async executeBlindQuery(query: EncryptedQueryPayload): Promise<{
    rows: EncryptedRowRecord[];
    serverExecMs: number;
  }> {
    const t0 = performance.now();
    const tenantId = query.tenant_id || "banque_a";

    if (query.versioned_predicates && query.versioned_predicates.length > 0) {
      const seen = new Map<string, EncryptedRowRecord>();
      for (const b of query.versioned_predicates) {
        for (const r of this.querySingleBundle(tenantId, b, query)) {
          seen.set(r.id, r);
        }
      }
      return {
        rows: Array.from(seen.values()),
        serverExecMs: Math.round((performance.now() - t0) * 1000) / 1000,
      };
    }

    const rows = this.querySingleBundle(tenantId, null, query);
    return {
      rows,
      serverExecMs: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  public async listAllEncryptedRows(tenantId?: string): Promise<EncryptedRowRecord[]> {
    if (tenantId) {
      return this.db
        .prepare("SELECT * FROM encrypted_rows WHERE tenant_id = ?")
        .all(tenantId) as unknown as EncryptedRowRecord[];
    }
    return this.db
      .prepare("SELECT * FROM encrypted_rows")
      .all() as unknown as EncryptedRowRecord[];
  }

  public async close(): Promise<void> {
    this.db.close();
  }
}

/**
 * Upstream PostgreSQL 16 blind store using `TEXT[]` + `GIN` index when `DATABASE_URL` is configured.
 */
export class ProxyPostgresUpstream implements ProxyUpstreamStore {
  public readonly engine = "postgres" as const;
  private readonly pool: Pool;

  constructor(databaseUrl: string) {
    this.pool = new Pool({ connectionString: databaseUrl });
  }

  public async init(): Promise<void> {
    await this.pool.query(`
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
        range_tokens TEXT[] NOT NULL DEFAULT '{}'::text[],
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_pg_blind_tenant_kv ON encrypted_rows (tenant_id, key_version);
      CREATE INDEX IF NOT EXISTS idx_pg_blind_ville ON encrypted_rows (tenant_id, blind_idx_ville);
      CREATE INDEX IF NOT EXISTS idx_pg_blind_statut ON encrypted_rows (tenant_id, blind_idx_statut);
      CREATE INDEX IF NOT EXISTS idx_pg_range_tokens_gin ON encrypted_rows USING GIN (range_tokens);
    `);
  }

  public async insertEncryptedRow(row: EncryptedRowRecord): Promise<void> {
    const tokens = JSON.parse(row.range_tokens_json) as string[];
    await this.pool.query(
      `INSERT INTO encrypted_rows (
         id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
         blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text[],$11)
       ON CONFLICT (id) DO UPDATE SET
         tenant_id = EXCLUDED.tenant_id,
         key_version = EXCLUDED.key_version,
         ciphertext_b64 = EXCLUDED.ciphertext_b64,
         iv_b64 = EXCLUDED.iv_b64,
         auth_tag_b64 = EXCLUDED.auth_tag_b64,
         blind_idx_ville = EXCLUDED.blind_idx_ville,
         blind_idx_statut = EXCLUDED.blind_idx_statut,
         bloom_hex = EXCLUDED.bloom_hex,
         range_tokens = EXCLUDED.range_tokens,
         created_at = EXCLUDED.created_at`,
      [
        row.id,
        row.tenant_id,
        row.key_version,
        row.ciphertext_b64,
        row.iv_b64,
        row.auth_tag_b64,
        row.blind_idx_ville,
        row.blind_idx_statut,
        row.bloom_hex,
        tokens,
        row.created_at,
      ],
    );
  }

  private async querySingleBundle(
    tenantId: string,
    bundle: VersionedBlindPredicateTokens | null,
    legacy: EncryptedQueryPayload,
  ): Promise<EncryptedRowRecord[]> {
    const ville = bundle ? bundle.blind_idx_ville : legacy.blind_idx_ville;
    const statut = bundle ? bundle.blind_idx_statut : legacy.blind_idx_statut;
    const bloom = bundle ? bundle.bloom_mask_hex : legacy.bloom_mask_hex;
    const rangeTokens = bundle ? bundle.range_tokens : legacy.range_tokens;

    if (rangeTokens !== undefined && rangeTokens.length === 0) return [];

    const params: unknown[] = [tenantId];
    const clauses: string[] = ["tenant_id = $1"];

    if (bundle) {
      params.push(bundle.key_version);
      clauses.push(`key_version = $${params.length}`);
    }
    if (ville) {
      params.push(ville);
      clauses.push(`blind_idx_ville = $${params.length}`);
    }
    if (statut) {
      params.push(statut);
      clauses.push(`blind_idx_statut = $${params.length}`);
    }
    if (rangeTokens && rangeTokens.length > 0) {
      params.push(rangeTokens);
      clauses.push(`range_tokens && $${params.length}::text[]`);
    }

    const res = await this.pool.query<{
      id: string;
      tenant_id: string;
      key_version: number;
      ciphertext_b64: string;
      iv_b64: string;
      auth_tag_b64: string;
      blind_idx_ville: string;
      blind_idx_statut: string;
      bloom_hex: string;
      range_tokens: string[];
      created_at: string;
    }>(
      `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
              blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
       FROM encrypted_rows WHERE ${clauses.join(" AND ")}`,
      params,
    );

    let rows: EncryptedRowRecord[] = res.rows.map((r) => ({
      id: r.id,
      tenant_id: r.tenant_id,
      key_version: Number(r.key_version),
      ciphertext_b64: r.ciphertext_b64,
      iv_b64: r.iv_b64,
      auth_tag_b64: r.auth_tag_b64,
      blind_idx_ville: r.blind_idx_ville,
      blind_idx_statut: r.blind_idx_statut,
      bloom_hex: r.bloom_hex,
      range_tokens_json: JSON.stringify(r.range_tokens ?? []),
      created_at: r.created_at,
    }));

    if (bloom) {
      const mask = bloom.toLowerCase();
      rows = rows.filter((r) => matchesBloomMaskHex(r.bloom_hex, mask));
    }
    return rows;
  }

  public async executeBlindQuery(query: EncryptedQueryPayload): Promise<{
    rows: EncryptedRowRecord[];
    serverExecMs: number;
  }> {
    const t0 = performance.now();
    const tenantId = query.tenant_id || "banque_a";

    if (query.versioned_predicates && query.versioned_predicates.length > 0) {
      const seen = new Map<string, EncryptedRowRecord>();
      for (const b of query.versioned_predicates) {
        for (const r of await this.querySingleBundle(tenantId, b, query)) {
          seen.set(r.id, r);
        }
      }
      return {
        rows: Array.from(seen.values()),
        serverExecMs: Math.round((performance.now() - t0) * 1000) / 1000,
      };
    }

    const rows = await this.querySingleBundle(tenantId, null, query);
    return {
      rows,
      serverExecMs: Math.round((performance.now() - t0) * 1000) / 1000,
    };
  }

  public async listAllEncryptedRows(tenantId?: string): Promise<EncryptedRowRecord[]> {
    const res = tenantId
      ? await this.pool.query("SELECT * FROM encrypted_rows WHERE tenant_id = $1", [tenantId])
      : await this.pool.query("SELECT * FROM encrypted_rows");
    return res.rows.map((r) => ({
      ...r,
      key_version: Number(r.key_version),
      range_tokens_json: JSON.stringify(r.range_tokens ?? []),
    })) as EncryptedRowRecord[];
  }

  public async close(): Promise<void> {
    await this.pool.end();
  }
}
