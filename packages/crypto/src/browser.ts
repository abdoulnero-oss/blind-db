import {
  ancestorsForValue32,
  dateToUnixSeconds32,
  formatDyadicHmacInput,
  minimalDyadicCover32,
} from "./dyadic-math.js";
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

export const DEFAULT_DEMO_MASTER_KEY_HEX =
  "7b4e9a1c3f8d2065b4a8c1e7930d5f2a6c8e1b4d7a0f3c9e2b5d8a1f4c7e0b3d";

export const DEFAULT_CLINIQUE_B_KEY_HEX =
  "2a9f4c81d60e3b75f184a2c90e6d53b7a1f482c6d903e5b8174a6c2f90d8e351";

const encoder = new TextEncoder();

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error("WebCrypto API (crypto.subtle) indisponible dans cet environnement.");
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function zeroizeDerivedKeySetWeb(
  keys: DerivedKeySet | null | undefined,
): void {
  if (!keys) return;
  keys.kEnc.fill(0);
  keys.kIdx.fill(0);
  keys.kRange.fill(0);
}

export function generateMasterKeyHexBrowser(): string {
  const wc = getWebCrypto();
  const buf = new Uint8Array(MASTER_KEY_BYTES);
  wc.getRandomValues(buf);
  return bytesToHex(buf);
}

/**
 * Browser WebCrypto HKDF-SHA256 derivation producing exact byte-for-byte parity
 * with `node:crypto.hkdfSync` in `@blind-db/crypto`.
 */
export async function deriveSubkeysWebCrypto(
  masterKeyHexOrBytes: string | Uint8Array,
): Promise<DerivedKeySet> {
  const wc = getWebCrypto();
  const masterBytes =
    typeof masterKeyHexOrBytes === "string"
      ? hexToBytes(masterKeyHexOrBytes)
      : masterKeyHexOrBytes;

  if (masterBytes.byteLength !== MASTER_KEY_BYTES) {
    throw new Error(
      `La clé maître doit faire exactement ${MASTER_KEY_BYTES} octets (64 caractères hex).`,
    );
  }

  const baseKey = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(masterBytes),
    "HKDF",
    false,
    ["deriveBits"],
  );

  const saltBuf = toArrayBuffer(encoder.encode(HKDF_SALT));

  const [encBits, idxBits, rangeBits, fpDigest] = await Promise.all([
    wc.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBuf,
        info: toArrayBuffer(encoder.encode(HKDF_INFO_ENC)),
      },
      baseKey,
      256,
    ),
    wc.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBuf,
        info: toArrayBuffer(encoder.encode(HKDF_INFO_IDX)),
      },
      baseKey,
      256,
    ),
    wc.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBuf,
        info: toArrayBuffer(encoder.encode(HKDF_INFO_RANGE)),
      },
      baseKey,
      256,
    ),
    wc.subtle.digest(
      "SHA-256",
      toArrayBuffer(
        concatUint8(
          encoder.encode("blind-db:key-fingerprint:v1:"),
          masterBytes,
        ),
      ),
    ),
  ]);

  return {
    kEnc: new Uint8Array(encBits),
    kIdx: new Uint8Array(idxBits),
    kRange: new Uint8Array(rangeBits),
    fingerprint: bytesToHex(new Uint8Array(fpDigest)).slice(0, 12),
  };
}

function concatUint8(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function hmacSha256Bytes(
  keyBytes: Uint8Array,
  message: string,
): Promise<Uint8Array> {
  const wc = getWebCrypto();
  const key = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await wc.subtle.sign(
    "HMAC",
    key,
    toArrayBuffer(encoder.encode(message)),
  );
  return new Uint8Array(sig);
}

export async function computeBlindIndexWeb(
  column: string,
  value: string,
  kIdx: Uint8Array,
): Promise<string> {
  const normalized = normalizeIndexValue(value);
  const digest = await hmacSha256Bytes(
    kIdx,
    `blind_idx:v1:${column}:${normalized}`,
  );
  return bytesToHex(digest);
}

export async function computeEncryptedBloomHexWeb(
  kIdx: Uint8Array,
  ...textFields: readonly string[]
): Promise<string> {
  const bloom = new Uint8Array(BLOOM_BYTE_SIZE);
  const tokens = tokenizeKeywords(...textFields);

  const wc = getWebCrypto();
  const hmacKey = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(kIdx),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  for (const token of tokens) {
    for (let h = 0; h < BLOOM_HASH_FUNCTIONS; h += 1) {
      const sig = await wc.subtle.sign(
        "HMAC",
        hmacKey,
        toArrayBuffer(encoder.encode(`bloom:v1:h${h}:${token}`)),
      );
      const view = new DataView(sig);
      const pos = view.getUint32(0, false) % BLOOM_BIT_SIZE;
      setBloomBit(bloom, pos);
    }
  }

  return bytesToHex(bloom);
}

function shuffleWeb(items: string[]): string[] {
  const wc = getWebCrypto();
  const arr = [...items];
  if (arr.length <= 1) return arr;
  const randWords = new Uint32Array(arr.length);
  wc.getRandomValues(randWords);
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = (randWords[i] ?? 0) % (i + 1);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

export async function computeRowRangeTokensWeb(
  column: string,
  value: number,
  kRange: Uint8Array,
): Promise<string[]> {
  const wc = getWebCrypto();
  const hmacKey = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(kRange),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const nodes = ancestorsForValue32(value);
  const tokens = await Promise.all(
    nodes.map(async (node) => {
      const sig = await wc.subtle.sign(
        "HMAC",
        hmacKey,
        toArrayBuffer(encoder.encode(formatDyadicHmacInput(column, node))),
      );
      return bytesToHex(new Uint8Array(sig)).slice(0, 32);
    }),
  );

  return shuffleWeb(tokens);
}

export async function computeRowDateRangeTokensWeb(
  column: string,
  dateValue: Date | string | number,
  kRange: Uint8Array,
): Promise<string[]> {
  return computeRowRangeTokensWeb(column, dateToUnixSeconds32(dateValue), kRange);
}

export async function computeQueryRangeTokensWeb(
  column: string,
  minInclusive: number,
  maxInclusive: number,
  kRange: Uint8Array,
): Promise<string[]> {
  const wc = getWebCrypto();
  const hmacKey = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(kRange),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const cover = minimalDyadicCover32(minInclusive, maxInclusive);
  const tokens = await Promise.all(
    cover.map(async (node) => {
      const sig = await wc.subtle.sign(
        "HMAC",
        hmacKey,
        toArrayBuffer(encoder.encode(formatDyadicHmacInput(column, node))),
      );
      return bytesToHex(new Uint8Array(sig)).slice(0, 32);
    }),
  );

  return shuffleWeb(tokens);
}

function resolveWebContext(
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

export async function encryptCompteRowWeb(
  input: NewCompteInput | ComptePlaintext,
  keys: DerivedKeySet,
  tableOrOptions?: string | EncryptionContextOptions,
): Promise<{ plaintext: ComptePlaintext; encryptedRow: EncryptedRowRecord }> {
  const wc = getWebCrypto();
  const ctx = resolveWebContext(tableOrOptions);
  const id =
    input.id ??
    `row_${wc.randomUUID ? wc.randomUUID().replace(/-/g, "").slice(0, 12) : Date.now().toString(36)}`;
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

  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  wc.getRandomValues(iv);

  const aesKey = await wc.subtle.importKey(
    "raw",
    toArrayBuffer(keys.kEnc),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );

  const aad = encoder.encode(`${ctx.table}:${id}:${ctx.tenantId}:${ctx.keyVersion}`);
  const paddedPlainBytes = padPlaintextTo64Bytes(JSON.stringify(plaintext));

  const combinedBuf = await wc.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    aesKey,
    toArrayBuffer(paddedPlainBytes),
  );
  const combined = new Uint8Array(combinedBuf);
  const ciphertext = combined.subarray(0, combined.length - AES_GCM_TAG_BYTES);
  const authTag = combined.subarray(combined.length - AES_GCM_TAG_BYTES);

  const [
    blind_idx_ville,
    blind_idx_statut,
    bloom_hex,
    soldeTokens,
    dateTokens,
  ] = await Promise.all([
    computeBlindIndexWeb("ville", plaintext.ville, keys.kIdx),
    computeBlindIndexWeb("statut", plaintext.statut, keys.kIdx),
    computeEncryptedBloomHexWeb(
      keys.kIdx,
      plaintext.titulaire,
      plaintext.libelle,
    ),
    computeRowRangeTokensWeb("solde", plaintext.solde, keys.kRange),
    computeRowDateRangeTokensWeb("created_at", plaintext.createdAt, keys.kRange),
  ]);

  const rangeTokens = shuffleWeb([...soldeTokens, ...dateTokens]);

  return {
    plaintext,
    encryptedRow: {
      id,
      tenant_id: ctx.tenantId,
      key_version: ctx.keyVersion,
      ciphertext_b64: bytesToBase64(ciphertext),
      iv_b64: bytesToBase64(iv),
      auth_tag_b64: bytesToBase64(authTag),
      blind_idx_ville,
      blind_idx_statut,
      bloom_hex,
      range_tokens_json: JSON.stringify(rangeTokens),
      created_at: createdAt,
    },
  };
}

export interface DecryptRowWebOptions {
  table?: string;
  expectedTenantId?: string;
}

export async function decryptCompteRowWeb(
  row: EncryptedRowRecord,
  keys: DerivedKeySet,
  tableOrOptions?: string | DecryptRowWebOptions,
): Promise<ComptePlaintext> {
  const wc = getWebCrypto();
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
      `Isolation multi-locataires violée : ligne "${row.id}" (${rowTenantId}) refusée par le locataire "${expectedTenantId}".`,
      "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
    );
  }

  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  let authTag: Uint8Array;

  try {
    iv = base64ToBytes(row.iv_b64);
    ciphertext = base64ToBytes(row.ciphertext_b64);
    authTag = base64ToBytes(row.auth_tag_b64);
  } catch {
    throw new BlindDecryptionError(
      row.id,
      `Encodage Base64 invalide sur la ligne "${row.id}".`,
      "MALFORMED_CIPHERTEXT",
    );
  }

  if (iv.length !== AES_GCM_IV_BYTES || authTag.length !== AES_GCM_TAG_BYTES) {
    throw new BlindDecryptionError(
      row.id,
      `IV ou AuthTag invalide sur la ligne "${row.id}".`,
      "MALFORMED_CIPHERTEXT",
    );
  }

  let plainBuf: ArrayBuffer;
  try {
    const aesKey = await wc.subtle.importKey(
      "raw",
      toArrayBuffer(keys.kEnc),
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );
    const aad = encoder.encode(`${table}:${row.id}:${rowTenantId}:${rowKeyVersion}`);
    const combined = concatUint8(ciphertext, authTag);

    plainBuf = await wc.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      toArrayBuffer(combined),
    );
  } catch {
    throw new BlindDecryptionError(
      row.id,
      `Échec d'authentification AES-256-GCM sur "${table}:${row.id}:${rowTenantId}:v${rowKeyVersion}" : clé invalide, isolation inter-locataires violée ou altération (AAD mismatch).`,
      "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
    );
  }

  try {
    const json = unpadPlaintextUtf8(new Uint8Array(plainBuf));
    return JSON.parse(json) as ComptePlaintext;
  } catch {
    throw new BlindDecryptionError(
      row.id,
      `Padding 64 octets corrompu sur la ligne "${row.id}".`,
      "PADDING_CORRUPTED",
    );
  }
}

async function buildVersionPredicateTokensWeb(
  parsed: ParsedSqlQuery,
  keys: DerivedKeySet,
  keyVersion: number,
): Promise<VersionedBlindPredicateTokens> {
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
        bundle.blind_idx_ville = await computeBlindIndexWeb(
          "ville",
          clause.value,
          keys.kIdx,
        );
      } else if (clause.column === "statut") {
        bundle.blind_idx_statut = await computeBlindIndexWeb(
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
    bundle.bloom_mask_hex = await computeEncryptedBloomHexWeb(
      keys.kIdx,
      keywordParts.join(" "),
    );
  }

  if (hasSoldeRange && hasDateRange) {
    const [soldeTokens, dateTokens] = await Promise.all([
      soldeMin <= soldeMax
        ? computeQueryRangeTokensWeb("solde", soldeMin, soldeMax, keys.kRange)
        : Promise.resolve([]),
      dateMin <= dateMax
        ? computeQueryRangeTokensWeb("created_at", dateMin, dateMax, keys.kRange)
        : Promise.resolve([]),
    ]);
    bundle.range_tokens =
      soldeTokens.length <= dateTokens.length ? soldeTokens : dateTokens;
  } else if (hasSoldeRange) {
    bundle.range_tokens =
      soldeMin <= soldeMax
        ? await computeQueryRangeTokensWeb("solde", soldeMin, soldeMax, keys.kRange)
        : [];
  } else if (hasDateRange) {
    bundle.range_tokens =
      dateMin <= dateMax
        ? await computeQueryRangeTokensWeb("created_at", dateMin, dateMax, keys.kRange)
        : [];
  }

  return bundle;
}

function isDerivedKeySetWeb(
  input: DerivedKeySet | Map<number, DerivedKeySet>,
): input is DerivedKeySet {
  return !(input instanceof Map);
}

export async function compileEncryptedSqlQueryWeb(
  sql: string,
  keysOrMap: DerivedKeySet | Map<number, DerivedKeySet>,
  tenantId: string = DEFAULT_TENANT_ID,
): Promise<{ parsed: ParsedSqlQuery; payload: EncryptedQueryPayload }> {
  const parsed = parseBlindSql(sql);

  if (isDerivedKeySetWeb(keysOrMap)) {
    const single = await buildVersionPredicateTokensWeb(
      parsed,
      keysOrMap,
      DEFAULT_KEY_VERSION,
    );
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
    throw new Error("Au moins une version de clé est requise.");
  }

  const bundles = await Promise.all(
    versions.map(([ver, keySet]) =>
      buildVersionPredicateTokensWeb(parsed, keySet, ver),
    ),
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

export async function decryptAndFilterQueryResultsWeb(
  encryptedRows: readonly EncryptedRowRecord[],
  parsed: ParsedSqlQuery,
  keysOrMap: DerivedKeySet | Map<number, DerivedKeySet>,
  expectedTenantId?: string,
): Promise<{
  rows: ComptePlaintext[];
  candidatesReceived: number;
  falsePositivesFiltered: number;
}> {
  const decrypted = await Promise.all(
    encryptedRows.map((encRow) => {
      const ver = encRow.key_version ?? DEFAULT_KEY_VERSION;
      const keySet = isDerivedKeySetWeb(keysOrMap)
        ? keysOrMap
        : keysOrMap.get(ver);
      if (!keySet) {
        throw new BlindDecryptionError(
          encRow.id,
          `Clé manquante pour key_version=v${ver} sur "${encRow.id}".`,
          "AUTH_TAG_OR_KEY_OR_AAD_MISMATCH",
        );
      }
      return decryptCompteRowWeb(encRow, keySet, {
        table: parsed.table,
        ...(expectedTenantId ? { expectedTenantId } : {}),
      });
    }),
  );
  const matched = decrypted.filter((plain) => matchesPlaintextQuery(plain, parsed));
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
export * from "./sql-parser.js";
export * from "./seed-data.js";
