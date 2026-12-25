import { performance } from "node:perf_hooks";
import { Pool } from "pg";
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

interface PgRowRaw {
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
}

function toStoredRow(r: PgRowRaw): StoredEncryptedRow {
  return {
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
    created_at:
      typeof r.created_at === "string"
        ? r.created_at
        : new Date(r.created_at).toISOString(),
  };
}

/**
 * Zero-Trust PostgreSQL 16 storage backend activated automatically when `DATABASE_URL` is set.
 * Uses native `TEXT[]` + `GIN` index (`CREATE INDEX ... USING GIN (range_tokens)`) for fast
 * dyadic interval matching without ever seeing plaintext values or keys.
 */
export class BlindPostgresStore implements BlindStorageBackend {
  public readonly engine = "postgres" as const;
  private readonly pool: Pool;
  private readonly logs: BlindNetworkLogEntry[] = [];
  private readonly maxLogs = 60;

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

      CREATE INDEX IF NOT EXISTS idx_pg_blind_tenant_kv
        ON encrypted_rows (tenant_id, key_version);
      CREATE INDEX IF NOT EXISTS idx_pg_blind_ville
        ON encrypted_rows (tenant_id, blind_idx_ville);
      CREATE INDEX IF NOT EXISTS idx_pg_blind_statut
        ON encrypted_rows (tenant_id, blind_idx_statut);
      CREATE INDEX IF NOT EXISTS idx_pg_range_tokens_gin
        ON encrypted_rows USING GIN (range_tokens);
    `);
  }

  private parseRangeTokens(row: StoredEncryptedRow): string[] {
    const parsed = JSON.parse(row.range_tokens_json) as unknown;
    if (
      !Array.isArray(parsed) ||
      !parsed.every((t) => typeof t === "string" && /^[0-9a-f]{16,64}$/i.test(t))
    ) {
      throw new Error(
        "range_tokens_json must be a JSON array of opaque hex HMAC tokens.",
      );
    }
    return parsed as string[];
  }

  public async insertEncryptedRow(row: StoredEncryptedRow): Promise<void> {
    const rangeTokens = this.parseRangeTokens(row);
    await this.pool.query(
      `INSERT INTO encrypted_rows (
         id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
         blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text[], $11)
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
        rangeTokens,
        row.created_at,
      ],
    );
  }

  public async insertBatch(rows: readonly StoredEncryptedRow[]): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      for (const row of rows) {
        const rangeTokens = this.parseRangeTokens(row);
        await client.query(
          `INSERT INTO encrypted_rows (
             id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
             blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text[], $11)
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
            rangeTokens,
            row.created_at,
          ],
        );
      }
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  public async updateRotatedBatch(
    rows: readonly StoredEncryptedRow[],
  ): Promise<number> {
    await this.insertBatch(rows);
    return rows.length;
  }

  private async executeSingleBundle(
    tenantId: string | undefined,
    bundle: VersionedPredicateInput | null,
    legacyQuery: BlindQueryInput,
  ): Promise<{ rows: StoredEncryptedRow[]; plan: string }> {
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
      params.push(tenantId);
      sqlClauses.push(`tenant_id = $${params.length}`);
      planParts.push(`tenant=${tenantId}`);
    }

    if (bundle) {
      params.push(bundle.key_version);
      sqlClauses.push(`key_version = $${params.length}`);
      planParts.push(`v${bundle.key_version}`);
    }

    if (ville) {
      params.push(ville);
      sqlClauses.push(`blind_idx_ville = $${params.length}`);
      planParts.push(`idx_ville=${ville.slice(0, 10)}…`);
    }

    if (statut) {
      params.push(statut);
      sqlClauses.push(`blind_idx_statut = $${params.length}`);
      planParts.push(`idx_statut=${statut.slice(0, 10)}…`);
    }

    if (rangeTokens && rangeTokens.length > 0) {
      params.push(rangeTokens);
      sqlClauses.push(`range_tokens && $${params.length}::text[]`);
      planParts.push(`GIN(range_tokens && ${rangeTokens.length} tokens)`);
    }

    const whereSql =
      sqlClauses.length > 0 ? `WHERE ${sqlClauses.join(" AND ")}` : "";
    const res = await this.pool.query<PgRowRaw>(
      `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
              blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
       FROM encrypted_rows
       ${whereSql}
       ORDER BY created_at DESC`,
      params,
    );

    let rows = res.rows.map(toStoredRow);
    if (bloom) {
      const mask = bloom.toLowerCase();
      rows = rows.filter((r) => serverMatchesBloomHex(r.bloom_hex, mask));
      planParts.push(`bloom256=${mask.slice(0, 10)}…`);
    }

    return {
      rows,
      plan: planParts.length > 0 ? planParts.join(" AND ") : "PG full encrypted scan",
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
        const res = await this.executeSingleBundle(query.tenant_id, bundle, query);
        plans.push(`(${res.plan})`);
        for (const r of res.rows) {
          seen.set(r.id, r);
        }
      }
      const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
      return {
        rows: Array.from(seen.values()),
        serverExecMs,
        blindExecutionPlan: `PG16 GIN Multi-Version: ${plans.join(" OR ")}`,
      };
    }

    const res = await this.executeSingleBundle(query.tenant_id, null, query);
    const serverExecMs = Math.round((performance.now() - t0) * 1000) / 1000;
    return {
      rows: res.rows,
      serverExecMs,
      blindExecutionPlan: `PG16 GIN: ${res.plan}`,
    };
  }

  public async listAllEncryptedRows(
    tenantId?: string,
  ): Promise<StoredEncryptedRow[]> {
    const res = tenantId
      ? await this.pool.query<PgRowRaw>(
          `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
                  blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
           FROM encrypted_rows WHERE tenant_id = $1 ORDER BY created_at DESC`,
          [tenantId],
        )
      : await this.pool.query<PgRowRaw>(
          `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
                  blind_idx_ville, blind_idx_statut, bloom_hex, range_tokens, created_at
           FROM encrypted_rows ORDER BY created_at DESC`,
        );
    return res.rows.map(toStoredRow);
  }

  public async countRows(tenantId?: string): Promise<number> {
    const res = tenantId
      ? await this.pool.query<{ cnt: string }>(
          "SELECT COUNT(*)::int AS cnt FROM encrypted_rows WHERE tenant_id = $1",
          [tenantId],
        )
      : await this.pool.query<{ cnt: string }>(
          "SELECT COUNT(*)::int AS cnt FROM encrypted_rows",
        );
    return Number(res.rows[0]?.cnt ?? 0);
  }

  public async getKeyVersionStats(tenantId?: string): Promise<KeyVersionStat[]> {
    const res = tenantId
      ? await this.pool.query<{ tenant_id: string; key_version: number; cnt: number }>(
          `SELECT tenant_id, key_version, COUNT(*)::int AS cnt
           FROM encrypted_rows WHERE tenant_id = $1
           GROUP BY tenant_id, key_version ORDER BY tenant_id, key_version`,
          [tenantId],
        )
      : await this.pool.query<{ tenant_id: string; key_version: number; cnt: number }>(
          `SELECT tenant_id, key_version, COUNT(*)::int AS cnt
           FROM encrypted_rows
           GROUP BY tenant_id, key_version ORDER BY tenant_id, key_version`,
        );
    return res.rows.map((r) => ({
      tenant_id: r.tenant_id,
      key_version: Number(r.key_version),
      count: Number(r.cnt),
    }));
  }

  public async clearAll(tenantId?: string): Promise<void> {
    if (tenantId) {
      await this.pool.query("DELETE FROM encrypted_rows WHERE tenant_id = $1", [
        tenantId,
      ]);
    } else {
      await this.pool.query("TRUNCATE TABLE encrypted_rows");
    }
  }

  public async generateRawSqlDump(): Promise<RawSqlDumpResult> {
    const rows = await this.listAllEncryptedRows();
    return buildRawSqlDump(rows, "PostgreSQL 16 GIN Snapshot");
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
    await this.pool.end();
  }
}
