export const DEFAULT_TABLE_NAME = "comptes" as const;
export const DEFAULT_TENANT_ID = "banque_a" as const;
export const DEFAULT_KEY_VERSION = 1 as const;

/**
 * Plaintext banking / institutional record known ONLY to the trusted client.
 * Never transmitted or stored in cleartext on the server.
 */
export interface ComptePlaintext {
  id: string;
  titulaire: string;
  ville: string;
  statut: "Standard" | "Épargne" | "Entreprise" | "VIP" | string;
  solde: number; // Integer balance in FCFA (0 .. 4_294_967_295)
  libelle: string;
  numeroCompte: string;
  createdAt: string;
}

/**
 * Input when creating a new account from the client UI or SDK.
 */
export interface NewCompteInput {
  id?: string;
  titulaire: string;
  ville: string;
  statut: string;
  solde: number;
  libelle: string;
  numeroCompte?: string;
  createdAt?: string;
}

/**
 * Context binding a ciphertext and its blind tokens to a specific tenant and DEK version.
 */
export interface EncryptionContextOptions {
  table?: string;
  tenantId?: string;
  keyVersion?: number;
}

/**
 * Exact wire & storage format persisted by the untrusted blind server.
 * Contains ZERO plaintext and ZERO cryptographic keys.
 * `tenant_id` and `key_version` are authenticated via AES-256-GCM AAD (`table:rowId:tenantId:keyVersion`).
 */
export interface EncryptedRowRecord {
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

/**
 * Per-key-version token bundle allowing zero-downtime queries across active key rotations (v1 + v2).
 */
export interface VersionedBlindPredicateTokens {
  key_version: number;
  blind_idx_ville?: string;
  blind_idx_statut?: string;
  bloom_mask_hex?: string;
  range_tokens?: string[];
}

/**
 * Opaque encrypted query payload sent to `POST /api/query`.
 * No column values, keywords, dates, or thresholds appear in cleartext.
 */
export interface EncryptedQueryPayload {
  table: string;
  tenant_id: string;
  blind_idx_ville?: string;
  blind_idx_statut?: string;
  bloom_mask_hex?: string;
  range_tokens?: string[];
  /** Optional multi-version token bundles during progressive v1 -> v2 key rotation. */
  versioned_predicates?: VersionedBlindPredicateTokens[];
}

/**
 * Three domain-separated 256-bit subkeys derived from a 32-byte DEK / Master Key via HKDF-SHA256.
 */
export interface DerivedKeySet {
  /** AES-256-GCM authenticated row encryption key (32 bytes). */
  kEnc: Uint8Array;
  /** HMAC-SHA256 key for exact Blind Indexes and 256-bit encrypted Bloom filter (32 bytes). */
  kIdx: Uint8Array;
  /** HMAC-SHA256 key for 32-bit dyadic interval range tokens (integers & UNIX dates) (32 bytes). */
  kRange: Uint8Array;
  /** Non-reversible public key fingerprint (12 hex chars) safe for UI display. */
  fingerprint: string;
}

export type RangeOperator = ">" | ">=" | "<" | "<=" | "=" | "BETWEEN";

export interface ExactClause {
  kind: "exact";
  column: "ville" | "statut";
  value: string;
}

export interface KeywordClause {
  kind: "keyword";
  column: "mot_cle" | "titulaire" | "nom" | "libelle";
  keyword: string;
}

export interface NumericRangeClause {
  kind: "range";
  column: "solde" | "created_at";
  valueType: "integer" | "date";
  operator: RangeOperator;
  minInclusive: number;
  maxInclusive: number;
}

export type SqlWhereClause = ExactClause | KeywordClause | NumericRangeClause;

export interface ParsedSqlQuery {
  rawSql: string;
  table: string;
  clauses: SqlWhereClause[];
  orderBySolde?: "ASC" | "DESC";
  limit?: number;
}

export class BlindDecryptionError extends Error {
  public readonly rowId: string;
  public readonly reason:
    | "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH"
    | "MALFORMED_CIPHERTEXT"
    | "PADDING_CORRUPTED";

  constructor(
    rowId: string,
    message: string,
    reason:
      | "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH"
      | "MALFORMED_CIPHERTEXT"
      | "PADDING_CORRUPTED" = "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
  ) {
    super(message);
    this.name = "BlindDecryptionError";
    this.rowId = rowId;
    this.reason = reason;
  }
}
