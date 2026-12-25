import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  randomUUID,
} from "node:crypto";
import {
  ancestorsForValue32,
  dateToUnixSeconds32,
  formatDyadicHmacInput,
  minimalDyadicCover32,
} from "./dyadic-math.js";
import { zeroizeBuffer } from "./envelope.js";
import {
  BLOOM_BIT_SIZE,
  BLOOM_BYTE_SIZE,
  BLOOM_HASH_FUNCTIONS,
  bytesToHex,
  hexToBytes,
  normalizeIndexValue,
  setBloomBit,
  tokenizeKeywords,
} from "./normalize.js";
import { padPlaintextTo64Bytes, unpadPlaintextUtf8 } from "./padding.js";
import {
  applyPostDecryptionOrderAndLimit,
  matchesPlaintextQuery,
  parseBlindSql,
} from "./sql-parser.js";
import {
  BlindDecryptionError,
  type ComptePlaintext,
  DEFAULT_KEY_VERSION,
  DEFAULT_TABLE_NAME,
  DEFAULT_TENANT_ID,
  type DerivedKeySet,
  type EncryptedQueryPayload,
  type EncryptedRowRecord,
  type EncryptionContextOptions,
  type NewCompteInput,
  type ParsedSqlQuery,
  type VersionedBlindPredicateTokens,
} from "./types.js";

export const MASTER_KEY_BYTES = 32;
export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;

export const HKDF_SALT = "blind-db:hkdf-sha256:v1";
export const HKDF_INFO_ENC = "blind-db:k_enc:aes-256-gcm";
export const HKDF_INFO_IDX = "blind-db:k_idx:hmac-sha256";
export const HKDF_INFO_RANGE = "blind-db:k_range:dyadic-hmac-sha256";

/**
 * Default deterministic demo Master Key / DEK (32 bytes = 64 hex chars) for `banque_a` v1,
 * stored ONLY on the client.
 */
export const DEFAULT_DEMO_MASTER_KEY_HEX =
  "7b4e9a1c3f8d2065b4a8c1e7930d5f2a6c8e1b4d7a0f3c9e2b5d8a1f4c7e0b3d";

/**
 * Distinct deterministic demo DEK for `clinique_b` v1 proving strict cryptographic
 * multi-tenant isolation in the live split-screen demo.
 */
export const DEFAULT_CLINIQUE_B_KEY_HEX =
  "2a9f4c81d60e3b75f184a2c90e6d53b7a1f482c6d903e5b8174a6c2f90d8e351";

/**
 * Generates a fresh cryptographically secure 32-byte Master Key / DEK via `node:crypto`.
 */
export function generateMasterKey(): Buffer {
  return randomBytes(MASTER_KEY_BYTES);
}

export function generateMasterKeyHex(): string {
  return randomBytes(MASTER_KEY_BYTES).toString("hex");
}

export function parseMasterKeyHex(hex: string): Buffer {
  const bytes = Buffer.from(hexToBytes(hex));
  if (bytes.length !== MASTER_KEY_BYTES) {
    throw new Error(
      `La clé maître doit faire exactement ${MASTER_KEY_BYTES} octets (64 caractères hex), reçu : ${bytes.length} octets.`,
    );
  }
  return bytes;
}

/**
 * Derives 3 domain-separated 256-bit subkeys (`K_enc`, `K_idx`, `K_range`) from a
 * 32-byte local Master Key / DEK using RFC 5869 `HKDF-SHA256` (`node:crypto.hkdfSync`).
 */
export function deriveSubkeys(masterKey: Uint8Array): DerivedKeySet {
  if (masterKey.byteLength !== MASTER_KEY_BYTES) {
    throw new Error(
      `Master Key invalide : attendu ${MASTER_KEY_BYTES} octets, reçu ${masterKey.byteLength}.`,
    );
  }

  const salt = Buffer.from(HKDF_SALT, "utf8");
  const kEnc = new Uint8Array(
    hkdfSync("sha256", masterKey, salt, Buffer.from(HKDF_INFO_ENC, "utf8"), 32),
  );
  const kIdx = new Uint8Array(
    hkdfSync("sha256", masterKey, salt, Buffer.from(HKDF_INFO_IDX, "utf8"), 32),
  );
  const kRange = new Uint8Array(
    hkdfSync(
      "sha256",
      masterKey,
      salt,
      Buffer.from(HKDF_INFO_RANGE, "utf8"),
      32,
    ),
  );

  const fingerprint = createHash("sha256")
    .update("blind-db:key-fingerprint:v1:")
    .update(masterKey)
    .digest("hex")
    .slice(0, 12);

  return { kEnc, kIdx, kRange, fingerprint };
}

/**
 * Zeroizes all 3 derived subkey buffers (`kEnc`, `kIdx`, `kRange`) in place.
 */
export function zeroizeDerivedKeySet(keys: DerivedKeySet | null | undefined): void {
  if (!keys) return;
  zeroizeBuffer(keys.kEnc);
  zeroizeBuffer(keys.kIdx);
  zeroizeBuffer(keys.kRange);
}

/**
 * Derives subkeys from a temporary DEK, executes `fn`, and guarantees zeroization of
 * the derived subkey buffers (and optionally the DEK itself) in `finally`.
 */
export async function withDerivedSubkeys<T>(
  dek: Uint8Array,
  fn: (keys: DerivedKeySet) => T | Promise<T>,
  zeroizeInputDek = false,
): Promise<T> {
  const keys = deriveSubkeys(dek);
  try {
    return await fn(keys);
  } finally {
    zeroizeDerivedKeySet(keys);
    if (zeroizeInputDek) {
      zeroizeBuffer(dek);
    }
  }
}

/**
 * Canonical Additional Authenticated Data (AAD) binding a ciphertext irreversibly
 * to its table, primary key, tenant, and key version (`table:rowId:tenantId:keyVersion`).
 * Prevents cross-row swapping, cross-tenant leakage, and key-version downgrade attacks.
 */
export function buildRowAad(
  table: string,
  rowId: string,
  tenantId: string = DEFAULT_TENANT_ID,
  keyVersion: number = DEFAULT_KEY_VERSION,
): Buffer {
  return Buffer.from(`${table}:${rowId}:${tenantId}:${keyVersion}`, "utf8");
}

/**
 * Pads a UTF-8 plaintext to a strict multiple of 64 bytes (length-hiding padding)
 * and encrypts it using `AES-256-GCM` with a random 12-byte IV and versioned
 * multi-tenant AAD (`table:rowId:tenantId:keyVersion`).
 */
export function encryptPayloadAesGcm(
  plaintextUtf8: string,
  kEnc: Uint8Array,
  table: string,
  rowId: string,
  tenantId: string = DEFAULT_TENANT_ID,
  keyVersion: number = DEFAULT_KEY_VERSION,
): { ciphertext_b64: string; iv_b64: string; auth_tag_b64: string } {
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", kEnc, iv, {
    authTagLength: AES_GCM_TAG_BYTES,
  });
  cipher.setAAD(buildRowAad(table, rowId, tenantId, keyVersion));

  const paddedPlaintext = padPlaintextTo64Bytes(plaintextUtf8);
  const encrypted = Buffer.concat([
    cipher.update(paddedPlaintext),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return {
    ciphertext_b64: encrypted.toString("base64"),
    iv_b64: iv.toString("base64"),
    auth_tag_b64: authTag.toString("base64"),
  };
}

/**
 * Decrypts, authenticates (`table:rowId:tenantId:keyVersion`), and unpads (64-byte block)
 * an `AES-256-GCM` payload.
 * Guaranteed to throw `BlindDecryptionError` if the key is wrong, ciphertext/tag was
 * tampered with, key_version was downgraded, or rows were swapped across IDs or tenants.
 */
export function decryptPayloadAesGcm(
  payload: { ciphertext_b64: string; iv_b64: string; auth_tag_b64: string },
  kEnc: Uint8Array,
  table: string,
  rowId: string,
  tenantId: string = DEFAULT_TENANT_ID,
  keyVersion: number = DEFAULT_KEY_VERSION,
): string {
  let iv: Buffer;
  let ciphertext: Buffer;
  let authTag: Buffer;

  try {
    iv = Buffer.from(payload.iv_b64, "base64");
    ciphertext = Buffer.from(payload.ciphertext_b64, "base64");
    authTag = Buffer.from(payload.auth_tag_b64, "base64");
  } catch {
    throw new BlindDecryptionError(
      rowId,
      `Encodage Base64 corrompu sur la ligne "${rowId}".`,
      "MALFORMED_CIPHERTEXT",
    );
  }

  if (
    iv.length !== AES_GCM_IV_BYTES ||
    authTag.length !== AES_GCM_TAG_BYTES
  ) {
    throw new BlindDecryptionError(
      rowId,
      `Longueur IV (${iv.length}) ou AuthTag (${authTag.length}) invalide sur la ligne "${rowId}".`,
      "MALFORMED_CIPHERTEXT",
    );
  }

  let decrypted: Buffer;
  try {
    const decipher = createDecipheriv("aes-256-gcm", kEnc, iv, {
      authTagLength: AES_GCM_TAG_BYTES,
    });
    decipher.setAAD(buildRowAad(table, rowId, tenantId, keyVersion));
    decipher.setAuthTag(authTag);

    decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new BlindDecryptionError(
      rowId,
      `Échec d'authentification AES-256-GCM sur "${table}:${rowId}:${tenantId}:v${keyVersion}" : clé invalide, isolation inter-locataires violée, downgrade de version ou échange de ligne (AAD mismatch).`,
      "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
    );
  }

  try {
    return unpadPlaintextUtf8(decrypted);
  } catch {
    throw new BlindDecryptionError(
      rowId,
      `Padding 64 octets corrompu sur la ligne "${rowId}".`,
      "PADDING_CORRUPTED",
    );
  }
}

/**
 * Computes a domain-separated exact Blind Index via `HMAC-SHA256(K_idx, "blind_idx:v1:" + col + ":" + norm(val))`.
 */
export function computeBlindIndex(
  column: string,
  value: string,
  kIdx: Uint8Array,
): string {
  const normalized = normalizeIndexValue(value);
  return createHmac("sha256", kIdx)
    .update(`blind_idx:v1:${column}:${normalized}`, "utf8")
    .digest("hex");
}

/**
 * Computes the 4 HMAC-derived bit positions in [0..255] for a single normalized keyword token.
 */
export function computeBloomTokenPositions(
  normalizedToken: string,
  kIdx: Uint8Array,
): number[] {
  const positions: number[] = [];
  for (let h = 0; h < BLOOM_HASH_FUNCTIONS; h += 1) {
    const digest = createHmac("sha256", kIdx)
      .update(`bloom:v1:h${h}:${normalizedToken}`, "utf8")
      .digest();
    const pos = digest.readUInt32BE(0) % BLOOM_BIT_SIZE;
    positions.push(pos);
  }
  return positions;
}

/**
 * Builds a 256-bit encrypted Bloom filter (64 hex chars) from one or more text fields
 * using 4 HMAC-SHA256 hash functions keyed with `K_idx`.
 */
export function computeEncryptedBloomHex(
  kIdx: Uint8Array,
  ...textFields: readonly string[]
): string {
  const bloom = new Uint8Array(BLOOM_BYTE_SIZE);
  const tokens = tokenizeKeywords(...textFields);

  for (const token of tokens) {
    for (const bitPos of computeBloomTokenPositions(token, kIdx)) {
      setBloomBit(bloom, bitPos);
    }
  }

  return bytesToHex(bloom);
}

/**
 * Builds the 256-bit Bloom query mask (64 hex chars) for a keyword search query.
 */
export function computeBloomQueryMaskHex(
  keyword: string,
  kIdx: Uint8Array,
): string {
  return computeEncryptedBloomHex(kIdx, keyword);
}

function cryptoShuffleStrings(items: string[]): string[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const rand = randomBytes(4).readUInt32BE(0);
    const j = rand % (i + 1);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

/**
 * Computes the 33 dyadic prefix tokens for a 32-bit unsigned integer, hashed via
 * `HMAC-SHA256` with `K_range` (128-bit / 32-hex-char tokens) and shuffled randomly
 * so token order leaks zero tree-depth information to the server.
 */
export function computeRowRangeTokens(
  column: string,
  value: number,
  kRange: Uint8Array,
): string[] {
  const nodes = ancestorsForValue32(value);
  const tokens = nodes.map((node) =>
    createHmac("sha256", kRange)
      .update(formatDyadicHmacInput(column, node), "utf8")
      .digest("hex")
      .slice(0, 32),
  );
  return cryptoShuffleStrings(tokens);
}

/**
 * Computes the 33 dyadic prefix tokens for a Date / ISO string / UNIX timestamp (seconds).
 */
export function computeRowDateRangeTokens(
  column: string,
  dateValue: Date | string | number,
  kRange: Uint8Array,
): string[] {
  return computeRowRangeTokens(column, dateToUnixSeconds32(dateValue), kRange);
}

/**
 * Decomposes `[minInclusive, maxInclusive]` into the minimal dyadic interval cover
 * and hashes each prefix node with `K_range` via `HMAC-SHA256`.
 */
export function computeQueryRangeTokens(
  column: string,
  minInclusive: number,
  maxInclusive: number,
  kRange: Uint8Array,
): string[] {
  const cover = minimalDyadicCover32(minInclusive, maxInclusive);
  const tokens = cover.map((node) =>
    createHmac("sha256", kRange)
      .update(formatDyadicHmacInput(column, node), "utf8")
      .digest("hex")
      .slice(0, 32),
  );
  return cryptoShuffleStrings(tokens);
}

/**
 * Computes dyadic interval cover tokens for a date interval `[minDate, maxDate]`.
 */
export function computeQueryDateRangeTokens(
  column: string,
  minDate: Date | string | number,
  maxDate: Date | string | number,
  kRange: Uint8Array,
): string[] {
  return computeQueryRangeTokens(
    column,
    dateToUnixSeconds32(minDate),
    dateToUnixSeconds32(maxDate),
    kRange,
  );
}

function resolveEncryptionContext(
  tableOrOptions?: string | EncryptionContextOptions,
): Required<EncryptionContextOptions> {
  if (typeof tableOrOptions === "string") {
    return {
      table: tableOrOptions,
      tenantId: DEFAULT_TENANT_ID,
      keyVersion: DEFAULT_KEY_VERSION,
    };
  }
  return {
    table: tableOrOptions?.table ?? DEFAULT_TABLE_NAME,
    tenantId: tableOrOptions?.tenantId ?? DEFAULT_TENANT_ID,
    keyVersion: tableOrOptions?.keyVersion ?? DEFAULT_KEY_VERSION,
  };
}

/**
 * Encrypts a full `ComptePlaintext` record into an `EncryptedRowRecord` ready to be
 * sent to `POST /api/rows` on the blind server.
 * Indexes BOTH integer `solde` (33 tokens) and UNIX timestamp `created_at` (33 tokens)
 * with domain-separated dyadic range tokens, and applies 64-byte block padding + versioned multi-tenant AAD.
 */
export function encryptCompteRow(
  input: NewCompteInput | ComptePlaintext,
  keys: DerivedKeySet,
  tableOrOptions?: string | EncryptionContextOptions,
): { plaintext: ComptePlaintext; encryptedRow: EncryptedRowRecord } {
  const ctx = resolveEncryptionContext(tableOrOptions);
  const id = input.id ?? `row_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const createdAt =
    ("createdAt" in input && input.createdAt) || new Date().toISOString();
  const numeroCompte =
    input.numeroCompte ??
    `CI93-0142-${String(Math.floor(1000 + Math.random() * 9000))}-${String(Math.floor(1000 + Math.random() * 9000))}`;

  const plaintext: ComptePlaintext = {
    id,
    titulaire: input.titulaire.trim(),
    ville: input.ville.trim(),
    statut: input.statut.trim(),
    solde: Math.floor(input.solde),
    libelle: input.libelle.trim(),
    numeroCompte,
    createdAt,
  };

  const aead = encryptPayloadAesGcm(
    JSON.stringify(plaintext),
    keys.kEnc,
    ctx.table,
    id,
    ctx.tenantId,
    ctx.keyVersion,
  );
  const blind_idx_ville = computeBlindIndex("ville", plaintext.ville, keys.kIdx);
  const blind_idx_statut = computeBlindIndex(
    "statut",
    plaintext.statut,
    keys.kIdx,
  );
  const bloom_hex = computeEncryptedBloomHex(
    keys.kIdx,
    plaintext.titulaire,
    plaintext.libelle,
  );
  const soldeTokens = computeRowRangeTokens("solde", plaintext.solde, keys.kRange);
  const dateTokens = computeRowDateRangeTokens(
    "created_at",
    plaintext.createdAt,
    keys.kRange,
  );
  const rangeTokens = cryptoShuffleStrings([...soldeTokens, ...dateTokens]);

  const encryptedRow: EncryptedRowRecord = {
    id,
    tenant_id: ctx.tenantId,
    key_version: ctx.keyVersion,
    ciphertext_b64: aead.ciphertext_b64,
    iv_b64: aead.iv_b64,
    auth_tag_b64: aead.auth_tag_b64,
    blind_idx_ville,
    blind_idx_statut,
    bloom_hex,
    range_tokens_json: JSON.stringify(rangeTokens),
    created_at: createdAt,
  };

  return { plaintext, encryptedRow };
}

export interface DecryptRowOptions {
  table?: string;
  expectedTenantId?: string;
}

/**
 * Decrypts and authenticates a single `EncryptedRowRecord` returned by the blind server.
 * Verifies `AAD = table:rowId:tenantId:keyVersion` and optional `expectedTenantId` isolation.
 */
export function decryptCompteRow(
  row: EncryptedRowRecord,
  keys: DerivedKeySet,
  tableOrOptions?: string | DecryptRowOptions,
): ComptePlaintext {
  const table =
    typeof tableOrOptions === "string"
      ? tableOrOptions
      : (tableOrOptions?.table ?? DEFAULT_TABLE_NAME);
  const expectedTenantId =
    typeof tableOrOptions === "string"
      ? undefined
      : tableOrOptions?.expectedTenantId;

  const rowTenantId = row.tenant_id || DEFAULT_TENANT_ID;
  const rowKeyVersion = row.key_version ?? DEFAULT_KEY_VERSION;

  if (expectedTenantId && rowTenantId !== expectedTenantId) {
    throw new BlindDecryptionError(
      row.id,
      `Isolation multi-locataires violée : la ligne "${row.id}" appartient à "${rowTenantId}", attendu "${expectedTenantId}".`,
      "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
    );
  }

  const json = decryptPayloadAesGcm(
    row,
    keys.kEnc,
    table,
    row.id,
    rowTenantId,
    rowKeyVersion,
  );
  return JSON.parse(json) as ComptePlaintext;
}

function buildVersionPredicateTokens(
  parsed: ParsedSqlQuery,
  keys: DerivedKeySet,
  keyVersion: number,
): VersionedBlindPredicateTokens {
  const bundle: VersionedBlindPredicateTokens = {
    key_version: keyVersion,
  };

  let soldeMin = 0;
  let soldeMax = 0xffffffff;
  let hasSoldeRange = false;

  let dateMin = 0;
  let dateMax = 0xffffffff;
  let hasDateRange = false;

  const keywordParts: string[] = [];

  for (const clause of parsed.clauses) {
    if (clause.kind === "exact") {
      if (clause.column === "ville") {
        bundle.blind_idx_ville = computeBlindIndex(
          "ville",
          clause.value,
          keys.kIdx,
        );
      } else if (clause.column === "statut") {
        bundle.blind_idx_statut = computeBlindIndex(
          "statut",
          clause.value,
          keys.kIdx,
        );
      }
    } else if (clause.kind === "keyword") {
      keywordParts.push(clause.keyword);
    } else if (clause.kind === "range") {
      if (clause.column === "created_at") {
        hasDateRange = true;
        dateMin = Math.max(dateMin, clause.minInclusive);
        dateMax = Math.min(dateMax, clause.maxInclusive);
      } else {
        hasSoldeRange = true;
        soldeMin = Math.max(soldeMin, clause.minInclusive);
        soldeMax = Math.min(soldeMax, clause.maxInclusive);
      }
    }
  }

  if (keywordParts.length > 0) {
    bundle.bloom_mask_hex = computeBloomQueryMaskHex(
      keywordParts.join(" "),
      keys.kIdx,
    );
  }

  if (hasSoldeRange && hasDateRange) {
    // Select the tighter dyadic cover for server-side filtering; client post-filters both exact ranges.
    const soldeTokens =
      soldeMin <= soldeMax
        ? computeQueryRangeTokens("solde", soldeMin, soldeMax, keys.kRange)
        : [];
    const dateTokens =
      dateMin <= dateMax
        ? computeQueryRangeTokens("created_at", dateMin, dateMax, keys.kRange)
        : [];
    bundle.range_tokens =
      soldeTokens.length <= dateTokens.length ? soldeTokens : dateTokens;
  } else if (hasSoldeRange) {
    bundle.range_tokens =
      soldeMin <= soldeMax
        ? computeQueryRangeTokens("solde", soldeMin, soldeMax, keys.kRange)
        : [];
  } else if (hasDateRange) {
    bundle.range_tokens =
      dateMin <= dateMax
        ? computeQueryRangeTokens("created_at", dateMin, dateMax, keys.kRange)
        : [];
  }

  return bundle;
}

function isDerivedKeySet(
  input: DerivedKeySet | Map<number, DerivedKeySet>,
): input is DerivedKeySet {
  return !(input instanceof Map);
}

/**
 * Compiles a SQL SELECT statement into an opaque `EncryptedQueryPayload` containing
 * ONLY blind HMAC tokens, a 256-bit Bloom bitmask, and dyadic range HMAC tokens
 * (for both `solde` and `created_at` UNIX dates).
 *
 * Accepts either a single `DerivedKeySet` or a `Map<keyVersion, DerivedKeySet>` to
 * generate `versioned_predicates` enabling zero-downtime queries during `v1 -> v2` rotation.
 */
export function compileEncryptedSqlQuery(
  sql: string,
  keysOrMap: DerivedKeySet | Map<number, DerivedKeySet>,
  tenantId: string = DEFAULT_TENANT_ID,
): { parsed: ParsedSqlQuery; payload: EncryptedQueryPayload } {
  const parsed = parseBlindSql(sql);

  if (isDerivedKeySet(keysOrMap)) {
    const single = buildVersionPredicateTokens(parsed, keysOrMap, DEFAULT_KEY_VERSION);
    const payload: EncryptedQueryPayload = {
      table: parsed.table,
      tenant_id: tenantId,
      ...(single.blind_idx_ville ? { blind_idx_ville: single.blind_idx_ville } : {}),
      ...(single.blind_idx_statut ? { blind_idx_statut: single.blind_idx_statut } : {}),
      ...(single.bloom_mask_hex ? { bloom_mask_hex: single.bloom_mask_hex } : {}),
      ...(single.range_tokens !== undefined ? { range_tokens: single.range_tokens } : {}),
    };
    return { parsed, payload };
  }

  const versions = Array.from(keysOrMap.entries()).sort((a, b) => a[0] - b[0]);
  if (versions.length === 0) {
    throw new Error("Au moins une version de clé est requise pour compiler la requête.");
  }

  const bundles = versions.map(([ver, keySet]) =>
    buildVersionPredicateTokens(parsed, keySet, ver),
  );
  const latest = bundles[bundles.length - 1]!;

  const payload: EncryptedQueryPayload = {
    table: parsed.table,
    tenant_id: tenantId,
    ...(bundles.length === 1 && latest.blind_idx_ville
      ? { blind_idx_ville: latest.blind_idx_ville }
      : {}),
    ...(bundles.length === 1 && latest.blind_idx_statut
      ? { blind_idx_statut: latest.blind_idx_statut }
      : {}),
    ...(bundles.length === 1 && latest.bloom_mask_hex
      ? { bloom_mask_hex: latest.bloom_mask_hex }
      : {}),
    ...(bundles.length === 1 && latest.range_tokens !== undefined
      ? { range_tokens: latest.range_tokens }
      : {}),
    versioned_predicates: bundles,
  };

  return { parsed, payload };
}

/**
 * Decrypts candidate rows returned by the blind server, verifies each row's versioned
 * multi-tenant AAD (`table:rowId:tenantId:keyVersion`), and applies exact client-side SQL filtering.
 */
export function decryptAndFilterQueryResults(
  encryptedRows: readonly EncryptedRowRecord[],
  parsed: ParsedSqlQuery,
  keysOrMap: DerivedKeySet | Map<number, DerivedKeySet>,
  expectedTenantId?: string,
): {
  rows: ComptePlaintext[];
  candidatesReceived: number;
  falsePositivesFiltered: number;
} {
  const matched: ComptePlaintext[] = [];

  for (const encRow of encryptedRows) {
    const rowVersion = encRow.key_version ?? DEFAULT_KEY_VERSION;
    const keySet = isDerivedKeySet(keysOrMap)
      ? keysOrMap
      : keysOrMap.get(rowVersion);

    if (!keySet) {
      throw new BlindDecryptionError(
        encRow.id,
        `Clé introuvable pour key_version=v${rowVersion} sur la ligne "${encRow.id}".`,
        "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
      );
    }

    const plain = decryptCompteRow(encRow, keySet, {
      table: parsed.table,
      ...(expectedTenantId ? { expectedTenantId } : {}),
    });
    if (matchesPlaintextQuery(plain, parsed)) {
      matched.push(plain);
    }
  }

  const ordered = applyPostDecryptionOrderAndLimit(matched, parsed);
  return {
    rows: ordered,
    candidatesReceived: encryptedRows.length,
    falsePositivesFiltered: encryptedRows.length - matched.length,
  };
}

export * from "./types.js";
export * from "./normalize.js";
export * from "./dyadic-math.js";
export * from "./padding.js";
export * from "./envelope.js";
export * from "./sql-parser.js";
export * from "./seed-data.js";
