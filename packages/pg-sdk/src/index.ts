import { randomUUID } from "node:crypto";
import type { Pool, QueryResult, QueryResultRow } from "pg";
import {
  BlindDecryptionError,
  type DerivedKeySet,
  type KeyProvider,
  MAX_UINT32_RANGE,
  TenantEnvelopeKeyring,
  computeBlindIndex,
  computeBloomQueryMaskHex,
  computeEncryptedBloomHex,
  matchesBloomMaskHex,
  computeQueryDateRangeTokens,
  computeQueryRangeTokens,
  computeRowDateRangeTokens,
  computeRowRangeTokens,
  dateToUnixSeconds32,
  decryptPayloadAesGcm,
  deriveSubkeys,
  encryptPayloadAesGcm,
  normalizeIndexValue,
  tokenizeKeywords,
  zeroizeBuffer,
  zeroizeDerivedKeySet,
} from "@blind-db/crypto";

export type RangeFieldKind = "integer" | "date";

export type RangeFieldsSpec =
  | readonly string[]
  | Readonly<Record<string, RangeFieldKind>>;

export interface BlindTableConfig<
  TRow extends Record<string, unknown> = Record<string, unknown>,
> {
  /** PostgreSQL table name (`^[a-z_][a-z0-9_]{0,62}$`). */
  name: string;
  /** Primary key field name in `TRow` (defaults to `"id"`). */
  idField?: keyof TRow & string;
  /** Fields indexed via exact HMAC-SHA256 Blind Indexes stored in JSONB `blind_exact`. */
  exactFields?: readonly (keyof TRow & string)[];
  /** Text fields indexed into the 256-bit encrypted Bloom filter (`bloom_hex`). */
  keywordFields?: readonly (keyof TRow & string)[];
  /**
   * Fields indexed with 32-bit dyadic interval tokens in PostgreSQL `TEXT[]` + `GIN` index.
   * Pass a string array (defaults to `"integer"`) or `{ field: "integer" | "date" }`.
   */
  rangeFields?: RangeFieldsSpec;
}

export interface BlindTableDefinition<
  TRow extends Record<string, unknown> = Record<string, unknown>,
> {
  readonly _rowType?: TRow;
  readonly name: string;
  readonly idField: string;
  readonly exactFields: readonly string[];
  readonly keywordFields: readonly string[];
  readonly rangeFields: Readonly<Record<string, RangeFieldKind>>;
  /** Generates the idempotent PostgreSQL 16 DDL + GIN indexes (`range_tokens` & `blind_exact`). */
  generateMigrationSql(): string;
}

export interface RangeFilterCondition {
  gt?: number | Date | string;
  gte?: number | Date | string;
  lt?: number | Date | string;
  lte?: number | Date | string;
  eq?: number | Date | string;
  between?: readonly [number | Date | string, number | Date | string];
}

export interface BlindFindWhereOptions {
  exact?: Readonly<Record<string, string>>;
  keyword?: string | readonly string[];
  range?: Readonly<Record<string, RangeFilterCondition>>;
  limit?: number;
}

export interface RotateKeysOptions {
  batchSize?: number;
  onProgress?: (progress: KeyRotationProgress) => void;
}

export interface KeyRotationProgress {
  previousVersion: number;
  newVersion: number;
  rotatedRows: number;
  totalPending: number;
  batchNumber: number;
}

export interface KeyRotationResult {
  previousVersion: number;
  newVersion: number;
  rotatedRows: number;
  batches: number;
}

export interface PgEncryptedStorageRow {
  id: string;
  tenant_id: string;
  key_version: number;
  ciphertext_b64: string;
  iv_b64: string;
  auth_tag_b64: string;
  blind_exact: Record<string, string>;
  bloom_hex: string;
  range_tokens: string[];
  created_at: string | Date;
}

/**
 * Minimal structural subset of `pg.Pool` so callers can pass a real `new Pool(...)`
 * or an in-memory test mock without boilerplate.
 */
export interface PgPoolLike {
  query<R extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[],
  ): Promise<Pick<QueryResult<R>, "rows" | "rowCount">>;
}

export interface CreateBlindClientOptions {
  pool: Pool | PgPoolLike;
  keyProvider: KeyProvider;
  tenantId: string;
  /** Optional shared `TenantEnvelopeKeyring` when multiple clients share wrapped envelopes. */
  keyring?: TenantEnvelopeKeyring;
}

const VALID_PG_IDENT = /^[a-z_][a-z0-9_]{0,62}$/;

function assertValidTableName(name: string): string {
  const cleaned = name.trim();
  if (!VALID_PG_IDENT.test(cleaned)) {
    throw new Error(
      `Nom de table PostgreSQL invalide "${name}". Autorisé : ^[a-z_][a-z0-9_]{0,62}$`,
    );
  }
  return cleaned;
}

function normalizeRangeFieldsSpec(
  spec?: RangeFieldsSpec,
): Record<string, RangeFieldKind> {
  if (!spec) return {};
  if (Array.isArray(spec)) {
    const out: Record<string, RangeFieldKind> = {};
    for (const col of spec) {
      out[col] = "integer";
    }
    return out;
  }
  return { ...(spec as Record<string, RangeFieldKind>) };
}

/**
 * Generates idempotent PostgreSQL 16 DDL for a blind-encrypted table with
 * `TEXT[]` dyadic range tokens and `GIN` indexes (`range_tokens` + `blind_exact`).
 */
export function generateBlindTableMigrationSql(tableName: string): string {
  const safeName = assertValidTableName(tableName);
  return [
    `CREATE TABLE IF NOT EXISTS ${safeName} (`,
    `  id TEXT PRIMARY KEY,`,
    `  tenant_id TEXT NOT NULL,`,
    `  key_version INTEGER NOT NULL DEFAULT 1,`,
    `  ciphertext_b64 TEXT NOT NULL,`,
    `  iv_b64 TEXT NOT NULL,`,
    `  auth_tag_b64 TEXT NOT NULL,`,
    `  blind_exact JSONB NOT NULL DEFAULT '{}'::jsonb,`,
    `  bloom_hex TEXT NOT NULL DEFAULT '',`,
    `  range_tokens TEXT[] NOT NULL DEFAULT '{}'::text[],`,
    `  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
    `);`,
    ``,
    `CREATE INDEX IF NOT EXISTS idx_${safeName}_tenant_kv`,
    `  ON ${safeName} (tenant_id, key_version);`,
    ``,
    `CREATE INDEX IF NOT EXISTS idx_${safeName}_blind_exact_gin`,
    `  ON ${safeName} USING GIN (blind_exact);`,
    ``,
    `CREATE INDEX IF NOT EXISTS idx_${safeName}_range_tokens_gin`,
    `  ON ${safeName} USING GIN (range_tokens);`,
  ].join("\n");
}

/**
 * Declares an encrypted PostgreSQL table schema specifying which columns receive
 * exact HMAC Blind Indexes, 256-bit encrypted Bloom keyword indexing, or
 * 32-bit dyadic interval tokens (integers and UNIX dates).
 */
export function defineBlindTable<
  TRow extends Record<string, unknown> = Record<string, unknown>,
>(config: BlindTableConfig<TRow>): BlindTableDefinition<TRow> {
  const name = assertValidTableName(config.name);
  const idField = config.idField ?? "id";
  const exactFields = [...(config.exactFields ?? [])];
  const keywordFields = [...(config.keywordFields ?? [])];
  const rangeFields = normalizeRangeFieldsSpec(config.rangeFields);

  return {
    name,
    idField,
    exactFields,
    keywordFields,
    rangeFields,
    generateMigrationSql: () => generateBlindTableMigrationSql(name),
  };
}

function toUint32Bound(
  raw: number | Date | string,
  kind: RangeFieldKind,
): number {
  if (kind === "date") {
    return dateToUnixSeconds32(raw);
  }
  const num = typeof raw === "number" ? Math.floor(raw) : Number(raw);
  if (!Number.isSafeInteger(num) || num < 0 || num > MAX_UINT32_RANGE) {
    throw new Error(
      `Valeur entière hors plage 32 bits [0..${MAX_UINT32_RANGE}] : ${String(raw)}`,
    );
  }
  return num;
}

function resolveRangeInterval(
  cond: RangeFilterCondition,
  kind: RangeFieldKind,
): { minInclusive: number; maxInclusive: number } {
  let min = 0;
  let max = MAX_UINT32_RANGE;

  if (cond.eq !== undefined) {
    const v = toUint32Bound(cond.eq, kind);
    min = Math.max(min, v);
    max = Math.min(max, v);
  }
  if (cond.between !== undefined) {
    const a = toUint32Bound(cond.between[0], kind);
    const b = toUint32Bound(cond.between[1], kind);
    min = Math.max(min, Math.min(a, b));
    max = Math.min(max, Math.max(a, b));
  }
  if (cond.gt !== undefined) {
    const v = toUint32Bound(cond.gt, kind);
    min = Math.max(min, v + 1);
  }
  if (cond.gte !== undefined) {
    const v = toUint32Bound(cond.gte, kind);
    min = Math.max(min, v);
  }
  if (cond.lt !== undefined) {
    const v = toUint32Bound(cond.lt, kind);
    max = Math.min(max, v - 1);
  }
  if (cond.lte !== undefined) {
    const v = toUint32Bound(cond.lte, kind);
    max = Math.min(max, v);
  }

  return { minInclusive: min, maxInclusive: max };
}

function matchesPlaintextRecord<TRow extends Record<string, unknown>>(
  row: TRow,
  tableDef: BlindTableDefinition<TRow>,
  where: BlindFindWhereOptions,
): boolean {
  if (where.exact) {
    for (const [col, expected] of Object.entries(where.exact)) {
      const actual = row[col];
      if (
        actual === undefined ||
        actual === null ||
        normalizeIndexValue(String(actual)) !== normalizeIndexValue(expected)
      ) {
        return false;
      }
    }
  }

  if (where.keyword) {
    const rawKeywords: string =
      typeof where.keyword === "string"
        ? where.keyword
        : where.keyword.join(" ");
    const queryTokens = tokenizeKeywords(rawKeywords);
    const texts = tableDef.keywordFields
      .map((field) => row[field])
      .filter((v): v is string => typeof v === "string");
    const haystack = normalizeIndexValue(texts.join(" "));
    const recordTokens = new Set(tokenizeKeywords(...texts));

    for (const qt of queryTokens) {
      if (!recordTokens.has(qt) && !haystack.includes(qt)) {
        return false;
      }
    }
  }

  if (where.range) {
    for (const [col, cond] of Object.entries(where.range)) {
      const kind = tableDef.rangeFields[col] ?? "integer";
      const actualRaw = row[col];
      if (actualRaw === undefined || actualRaw === null) {
        return false;
      }
      const actualVal = toUint32Bound(
        actualRaw as number | Date | string,
        kind,
      );
      const { minInclusive, maxInclusive } = resolveRangeInterval(cond, kind);
      if (actualVal < minInclusive || actualVal > maxInclusive) {
        return false;
      }
    }
  }

  return true;
}

function buildEncryptedPgRow<TRow extends Record<string, unknown>>(
  tableDef: BlindTableDefinition<TRow>,
  tenantId: string,
  keyVersion: number,
  keys: DerivedKeySet,
  row: TRow,
): { rowId: string; record: PgEncryptedStorageRow; normalizedRow: TRow } {
  const existingId = row[tableDef.idField];
  const rowId =
    typeof existingId === "string" && existingId.trim().length > 0
      ? existingId.trim()
      : `row_${randomUUID().replace(/-/g, "").slice(0, 12)}`;

  const normalizedRow = {
    ...row,
    [tableDef.idField]: rowId,
  } as TRow;

  const aead = encryptPayloadAesGcm(
    JSON.stringify(normalizedRow),
    keys.kEnc,
    tableDef.name,
    rowId,
    tenantId,
    keyVersion,
  );

  const blind_exact: Record<string, string> = {};
  for (const field of tableDef.exactFields) {
    const val = normalizedRow[field];
    if (val !== undefined && val !== null) {
      blind_exact[field] = computeBlindIndex(field, String(val), keys.kIdx);
    }
  }

  const keywordTexts = tableDef.keywordFields
    .map((field) => normalizedRow[field])
    .filter((v): v is string => typeof v === "string");
  const bloom_hex =
    keywordTexts.length > 0
      ? computeEncryptedBloomHex(keys.kIdx, ...keywordTexts)
      : "0".repeat(64);

  const range_tokens: string[] = [];
  for (const [field, kind] of Object.entries(tableDef.rangeFields)) {
    const val = normalizedRow[field];
    if (val === undefined || val === null) continue;
    const tokens =
      kind === "date"
        ? computeRowDateRangeTokens(
            field,
            val as Date | string | number,
            keys.kRange,
          )
        : computeRowRangeTokens(field, Number(val), keys.kRange);
    range_tokens.push(...tokens);
  }

  return {
    rowId,
    normalizedRow,
    record: {
      id: rowId,
      tenant_id: tenantId,
      key_version: keyVersion,
      ciphertext_b64: aead.ciphertext_b64,
      iv_b64: aead.iv_b64,
      auth_tag_b64: aead.auth_tag_b64,
      blind_exact,
      bloom_hex,
      range_tokens,
      created_at: new Date().toISOString(),
    },
  };
}

export interface BlindTableHandle<
  TRow extends Record<string, unknown> = Record<string, unknown>,
> {
  readonly definition: BlindTableDefinition<TRow>;
  readonly tenantId: string;

  generateMigrationSql(): string;
  ensureTable(): Promise<void>;
  insert(row: TRow): Promise<{ id: string; tenantId: string; keyVersion: number; row: TRow }>;
  findWhere(where?: BlindFindWhereOptions): Promise<TRow[]>;
  rotateKeys(options?: RotateKeysOptions): Promise<KeyRotationResult>;
  getKeyVersionBreakdown(): Promise<Array<{ keyVersion: number; count: number }>>;
}

export interface BlindPgClient {
  readonly tenantId: string;
  readonly keyProvider: KeyProvider;
  readonly keyring: TenantEnvelopeKeyring;

  /** Registers/binds an existing `BlindTableDefinition` to this tenant client. */
  table<TRow extends Record<string, unknown>>(
    definition: BlindTableDefinition<TRow>,
  ): BlindTableHandle<TRow>;

  /** Convenience fluent method combining `defineBlindTable` + binding to this client. */
  defineBlindTable<TRow extends Record<string, unknown>>(
    config: BlindTableConfig<TRow>,
  ): BlindTableHandle<TRow>;
}

/**
 * Creates a Zero-Trust PostgreSQL 16 client bound to a specific `tenantId` and
 * Envelope `KeyProvider` (`KEK -> DEK`).
 */
export function createBlindClient(
  options: CreateBlindClientOptions,
): BlindPgClient {
  const { keyProvider, tenantId } = options;
  const pgPool = options.pool as PgPoolLike;
  if (!tenantId.trim()) {
    throw new Error("createBlindClient requires a non-empty tenantId.");
  }
  const keyring = options.keyring ?? new TenantEnvelopeKeyring(keyProvider);

  async function deriveAllTenantVersionKeys(): Promise<Map<number, DerivedKeySet>> {
    await keyring.ensureTenantInitialized(tenantId);
    const versions = keyring.getKnownVersions(tenantId);
    const map = new Map<number, DerivedKeySet>();
    for (const version of versions) {
      const { dek } = await keyring.unwrapTenantDek(tenantId, version);
      try {
        map.set(version, deriveSubkeys(dek));
      } finally {
        zeroizeBuffer(dek);
      }
    }
    return map;
  }

  function zeroizeKeyMap(map: Map<number, DerivedKeySet>): void {
    for (const ks of map.values()) {
      zeroizeDerivedKeySet(ks);
    }
    map.clear();
  }

  function bindTable<TRow extends Record<string, unknown>>(
    definition: BlindTableDefinition<TRow>,
  ): BlindTableHandle<TRow> {
    const tableName = definition.name;

    return {
      definition,
      tenantId,

      generateMigrationSql(): string {
        return definition.generateMigrationSql();
      },

      async ensureTable(): Promise<void> {
        const sql = definition.generateMigrationSql();
        const statements = sql
          .split(/;\s*\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        for (const stmt of statements) {
          await pgPool.query(stmt);
        }
      },

      async insert(row: TRow) {
        const { dek, keyVersion } = await keyring.unwrapTenantDek(tenantId);
        const keys = deriveSubkeys(dek);
        zeroizeBuffer(dek);

        try {
          const { rowId, record, normalizedRow } = buildEncryptedPgRow(
            definition,
            tenantId,
            keyVersion,
            keys,
            row,
          );

          await pgPool.query(
            `INSERT INTO ${tableName} (
              id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
              blind_exact, bloom_hex, range_tokens
            ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::text[])
            ON CONFLICT (id) DO UPDATE SET
              key_version = EXCLUDED.key_version,
              ciphertext_b64 = EXCLUDED.ciphertext_b64,
              iv_b64 = EXCLUDED.iv_b64,
              auth_tag_b64 = EXCLUDED.auth_tag_b64,
              blind_exact = EXCLUDED.blind_exact,
              bloom_hex = EXCLUDED.bloom_hex,
              range_tokens = EXCLUDED.range_tokens`,
            [
              record.id,
              record.tenant_id,
              record.key_version,
              record.ciphertext_b64,
              record.iv_b64,
              record.auth_tag_b64,
              JSON.stringify(record.blind_exact),
              record.bloom_hex,
              record.range_tokens,
            ],
          );

          return { id: rowId, tenantId, keyVersion, row: normalizedRow };
        } finally {
          zeroizeDerivedKeySet(keys);
        }
      },

      async findWhere(where: BlindFindWhereOptions = {}): Promise<TRow[]> {
        const keyMap = await deriveAllTenantVersionKeys();
        try {
          const params: unknown[] = [tenantId];
          const versionDisjunctions: string[] = [];
          const bloomMasksByVersion = new Map<number, string>();

          const rawKeywords: string = !where.keyword
            ? ""
            : typeof where.keyword === "string"
              ? where.keyword
              : where.keyword.join(" ");

          for (const [version, keys] of keyMap.entries()) {
            params.push(version);
            const parts: string[] = [`key_version = $${params.length}`];

            if (where.exact && Object.keys(where.exact).length > 0) {
              const exactObj: Record<string, string> = {};
              for (const [col, val] of Object.entries(where.exact)) {
                exactObj[col] = computeBlindIndex(col, val, keys.kIdx);
              }
              params.push(JSON.stringify(exactObj));
              parts.push(`blind_exact @> $${params.length}::jsonb`);
            }

            if (where.range) {
              let emptyRange = false;
              for (const [col, cond] of Object.entries(where.range)) {
                const kind = definition.rangeFields[col] ?? "integer";
                const { minInclusive, maxInclusive } = resolveRangeInterval(
                  cond,
                  kind,
                );
                if (minInclusive > maxInclusive) {
                  emptyRange = true;
                  break;
                }
                const tokens =
                  kind === "date"
                    ? computeQueryDateRangeTokens(
                        col,
                        minInclusive,
                        maxInclusive,
                        keys.kRange,
                      )
                    : computeQueryRangeTokens(
                        col,
                        minInclusive,
                        maxInclusive,
                        keys.kRange,
                      );
                params.push(tokens);
                parts.push(`range_tokens && $${params.length}::text[]`);
              }
              if (emptyRange) {
                parts.push("FALSE");
              }
            }

            if (rawKeywords.trim().length > 0) {
              bloomMasksByVersion.set(
                version,
                computeBloomQueryMaskHex(rawKeywords, keys.kIdx),
              );
            }

            versionDisjunctions.push(`(${parts.join(" AND ")})`);
          }

          const whereSql =
            versionDisjunctions.length > 0
              ? `WHERE tenant_id = $1 AND (${versionDisjunctions.join(" OR ")})`
              : `WHERE tenant_id = $1`;

          const queryResult = await pgPool.query<PgEncryptedStorageRow>(
            `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
                    blind_exact, bloom_hex, range_tokens, created_at
             FROM ${tableName}
             ${whereSql}`,
            params,
          );

          const matched: TRow[] = [];
          for (const encRow of queryResult.rows) {
            if (encRow.tenant_id !== tenantId) {
              throw new BlindDecryptionError(
                encRow.id,
                `Isolation multi-locataires violée : PostgreSQL a renvoyé une ligne de "${encRow.tenant_id}" au locataire "${tenantId}".`,
                "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
              );
            }

            const version = encRow.key_version;
            const keys = keyMap.get(version);
            if (!keys) {
              throw new BlindDecryptionError(
                encRow.id,
                `Version de clé v${version} introuvable dans le trousseau du locataire "${tenantId}".`,
                "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
              );
            }

            const bloomMask = bloomMasksByVersion.get(version);
            if (bloomMask && !matchesBloomMaskHex(encRow.bloom_hex, bloomMask)) {
              continue;
            }

            const json = decryptPayloadAesGcm(
              encRow,
              keys.kEnc,
              tableName,
              encRow.id,
              encRow.tenant_id,
              version,
            );
            const plain = JSON.parse(json) as TRow;

            if (matchesPlaintextRecord(plain, definition, where)) {
              matched.push(plain);
            }
          }

          if (where.limit !== undefined && where.limit >= 0) {
            return matched.slice(0, where.limit);
          }
          return matched;
        } finally {
          zeroizeKeyMap(keyMap);
        }
      },

      async rotateKeys(
        rotateOptions: RotateKeysOptions = {},
      ): Promise<KeyRotationResult> {
        const batchSize = Math.max(1, Math.floor(rotateOptions.batchSize ?? 100));
        const { previousVersion, newVersion } =
          await keyring.rotateTenantDek(tenantId);

        const countRes = await pgPool.query<{ total: string | number }>(
          `SELECT COUNT(*)::int AS total FROM ${tableName} WHERE tenant_id = $1 AND key_version < $2`,
          [tenantId, newVersion],
        );
        const totalPending = Number(countRes.rows[0]?.total ?? 0);

        const keyMap = await deriveAllTenantVersionKeys();
        const nextKeys = keyMap.get(newVersion);
        if (!nextKeys) {
          zeroizeKeyMap(keyMap);
          throw new Error(`Nouvelle clé v${newVersion} introuvable après rotation.`);
        }

        let rotatedRows = 0;
        let batches = 0;

        try {
          while (true) {
            const batchRes = await pgPool.query<PgEncryptedStorageRow>(
              `SELECT id, tenant_id, key_version, ciphertext_b64, iv_b64, auth_tag_b64,
                      blind_exact, bloom_hex, range_tokens, created_at
               FROM ${tableName}
               WHERE tenant_id = $1 AND key_version < $2
               ORDER BY id ASC
               LIMIT $3`,
              [tenantId, newVersion, batchSize],
            );

            if (batchRes.rows.length === 0) {
              break;
            }

            batches += 1;

            for (const encRow of batchRes.rows) {
              const oldKeys = keyMap.get(encRow.key_version);
              if (!oldKeys) {
                throw new BlindDecryptionError(
                  encRow.id,
                  `Impossible de rechiffrer "${encRow.id}" : clé v${encRow.key_version} absente.`,
                  "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
                );
              }

              const plainJson = decryptPayloadAesGcm(
                encRow,
                oldKeys.kEnc,
                tableName,
                encRow.id,
                encRow.tenant_id,
                encRow.key_version,
              );
              const plain = JSON.parse(plainJson) as TRow;

              const { record: reEncrypted } = buildEncryptedPgRow(
                definition,
                tenantId,
                newVersion,
                nextKeys,
                plain,
              );

              await pgPool.query(
                `UPDATE ${tableName}
                 SET key_version = $1,
                     ciphertext_b64 = $2,
                     iv_b64 = $3,
                     auth_tag_b64 = $4,
                     blind_exact = $5::jsonb,
                     bloom_hex = $6,
                     range_tokens = $7::text[]
                 WHERE id = $8 AND tenant_id = $9 AND key_version = $10`,
                [
                  reEncrypted.key_version,
                  reEncrypted.ciphertext_b64,
                  reEncrypted.iv_b64,
                  reEncrypted.auth_tag_b64,
                  JSON.stringify(reEncrypted.blind_exact),
                  reEncrypted.bloom_hex,
                  reEncrypted.range_tokens,
                  encRow.id,
                  tenantId,
                  encRow.key_version,
                ],
              );

              rotatedRows += 1;
            }

            rotateOptions.onProgress?.({
              previousVersion,
              newVersion,
              rotatedRows,
              totalPending: Math.max(totalPending, rotatedRows),
              batchNumber: batches,
            });
          }

          return {
            previousVersion,
            newVersion,
            rotatedRows,
            batches,
          };
        } finally {
          zeroizeKeyMap(keyMap);
        }
      },

      async getKeyVersionBreakdown(): Promise<
        Array<{ keyVersion: number; count: number }>
      > {
        const res = await pgPool.query<{ key_version: number; count: number | string }>(
          `SELECT key_version, COUNT(*)::int AS count
           FROM ${tableName}
           WHERE tenant_id = $1
           GROUP BY key_version
           ORDER BY key_version ASC`,
          [tenantId],
        );
        return res.rows.map((r) => ({
          keyVersion: Number(r.key_version),
          count: Number(r.count),
        }));
      },
    };
  }

  return {
    tenantId,
    keyProvider,
    keyring,
    table: bindTable,
    defineBlindTable<TRow extends Record<string, unknown>>(
      config: BlindTableConfig<TRow>,
    ) {
      return bindTable(defineBlindTable(config));
    },
  };
}

export {
  AwsKmsKeyProvider,
  LocalEnvKeyProvider,
  TenantEnvelopeKeyring,
  type KeyProvider,
  type WrappedDekEnvelope,
} from "@blind-db/crypto";
