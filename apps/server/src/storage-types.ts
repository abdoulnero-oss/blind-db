export interface StoredEncryptedRow {
  id: string;
  tenant_id: string;
  key_version: number;
  ciphertext_b64: string;
  iv_b64: string;
  auth_tag_b64: string;
  blind_idx_ville: string;
  blind_idx_statut: string;
  bloom_hex: string;
  range_tokens_json: string;
  created_at: string;
}

export interface VersionedPredicateInput {
  key_version: number;
  blind_idx_ville?: string;
  blind_idx_statut?: string;
  bloom_mask_hex?: string;
  range_tokens?: string[];
}

export interface BlindQueryInput {
  table?: string;
  tenant_id?: string;
  blind_idx_ville?: string;
  blind_idx_statut?: string;
  bloom_mask_hex?: string;
  range_tokens?: string[];
  versioned_predicates?: VersionedPredicateInput[];
}

export interface KeyVersionStat {
  tenant_id: string;
  key_version: number;
  count: number;
}

export interface BlindNetworkLogEntry {
  id: string;
  timestamp: string;
  endpoint:
    | "POST /api/rows"
    | "POST /api/rows/batch"
    | "POST /api/rows/rotate-batch"
    | "POST /api/query"
    | "GET /api/raw-dump"
    | "DELETE /api/rows";
  serverExecMs: number;
  matchedCount?: number;
  receivedPayload: unknown;
  blindExecutionPlan?: string;
}

export interface RawSqlDumpResult {
  totalRows: number;
  readableRecordsExtracted: number;
  sqlDump: string;
  rows: StoredEncryptedRow[];
}

export interface BlindStorageBackend {
  readonly engine: "sqlite" | "postgres";
  init(): Promise<void>;
  insertEncryptedRow(row: StoredEncryptedRow): Promise<void>;
  insertBatch(rows: readonly StoredEncryptedRow[]): Promise<void>;
  updateRotatedBatch(rows: readonly StoredEncryptedRow[]): Promise<number>;
  executeBlindQuery(query: BlindQueryInput): Promise<{
    rows: StoredEncryptedRow[];
    serverExecMs: number;
    blindExecutionPlan: string;
  }>;
  listAllEncryptedRows(tenantId?: string): Promise<StoredEncryptedRow[]>;
  countRows(tenantId?: string): Promise<number>;
  getKeyVersionStats(tenantId?: string): Promise<KeyVersionStat[]>;
  clearAll(tenantId?: string): Promise<void>;
  generateRawSqlDump(): Promise<RawSqlDumpResult>;
  recordLog(
    entry: Omit<BlindNetworkLogEntry, "id" | "timestamp">,
  ): BlindNetworkLogEntry;
  getLogs(): BlindNetworkLogEntry[];
  close(): Promise<void>;
}

export const BLOOM_HEX_LENGTH = 64; // 256 bits = 32 bytes = 64 hex chars

/**
 * Pure bitwise Bloom check on 256-bit hex masks.
 * Requires ZERO cryptographic keys — the server only tests bit inclusion `(row & mask) == mask`.
 */
export function serverMatchesBloomHex(
  rowBloomHex: string,
  maskHex: string,
): boolean {
  if (
    rowBloomHex.length !== BLOOM_HEX_LENGTH ||
    maskHex.length !== BLOOM_HEX_LENGTH
  ) {
    return false;
  }
  const rowBuf = Buffer.from(rowBloomHex, "hex");
  const maskBuf = Buffer.from(maskHex, "hex");
  for (let i = 0; i < 32; i += 1) {
    const r = rowBuf[i] ?? 0;
    const m = maskBuf[i] ?? 0;
    if ((r & m) !== m) {
      return false;
    }
  }
  return true;
}

export function buildRawSqlDump(
  rows: StoredEncryptedRow[],
  engineLabel: string,
): RawSqlDumpResult {
  const lines: string[] = [
    "-- ============================================================================",
    `-- EXFILTRATED CLOUD DATABASE DUMP (${engineLabel} — untrusted-db-prod-01)`,
    `-- Timestamp : ${new Date().toISOString()}`,
    `-- Table     : encrypted_rows (${rows.length} records)`,
    "-- Key Vault : NONE (Zero-Trust Blind Server holds 0 cryptographic keys)",
    "-- ============================================================================",
    "",
    "CREATE TABLE encrypted_rows (",
    "  id TEXT PRIMARY KEY,",
    "  tenant_id TEXT NOT NULL,",
    "  key_version INTEGER NOT NULL,",
    "  ciphertext_b64 TEXT NOT NULL,",
    "  iv_b64 TEXT NOT NULL,",
    "  auth_tag_b64 TEXT NOT NULL,",
    "  blind_idx_ville TEXT NOT NULL,",
    "  blind_idx_statut TEXT NOT NULL,",
    "  bloom_hex TEXT NOT NULL,",
    "  range_tokens_json TEXT NOT NULL,",
    "  created_at TEXT NOT NULL",
    ");",
    "",
  ];

  let readableRecordsExtracted = 0;
  const sensitivePatterns =
    /\b(abidjan|yamoussoukro|bouake|bouaké|san-pedro|san-pédro|korhogo|daloa|kouassi|diallo|traore|traoré|ouattara|coulibaly|fcfa|CI93-0142|CLIN-B|cardiologie|pédiatrie|chirurgie)\b/i;

  for (const r of rows) {
    const serialized = `${r.ciphertext_b64} ${r.blind_idx_ville} ${r.blind_idx_statut} ${r.bloom_hex}`;
    if (sensitivePatterns.test(serialized)) {
      readableRecordsExtracted += 1;
    }

    const esc = (s: string) => s.replace(/'/g, "''");
    lines.push(
      `INSERT INTO encrypted_rows VALUES ('${esc(r.id)}', '${esc(r.tenant_id)}', ${r.key_version}, '${esc(r.ciphertext_b64)}', '${esc(r.iv_b64)}', '${esc(r.auth_tag_b64)}', '${esc(r.blind_idx_ville)}', '${esc(r.blind_idx_statut)}', '${esc(r.bloom_hex)}', '${esc(r.range_tokens_json)}', '${esc(r.created_at)}');`,
    );
  }

  return {
    totalRows: rows.length,
    readableRecordsExtracted,
    sqlDump: lines.join("\n"),
    rows,
  };
}
