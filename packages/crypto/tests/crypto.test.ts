import { describe, expect, it } from "vitest";
import {
  AwsKmsKeyProvider,
  BlindDecryptionError,
  CLINIQUE_B_SEED,
  DEFAULT_CLINIQUE_B_KEY_HEX,
  DEFAULT_DEMO_MASTER_KEY_HEX,
  INITIAL_COMPTES_SEED,
  LocalEnvKeyProvider,
  PADDING_BLOCK_BYTES,
  TenantEnvelopeKeyring,
  compileEncryptedSqlQuery,
  computeBlindIndex,
  computeBloomQueryMaskHex,
  computeEncryptedBloomHex,
  computeQueryDateRangeTokens,
  computeQueryRangeTokens,
  computeRowDateRangeTokens,
  computeRowRangeTokens,
  decryptAndFilterQueryResults,
  decryptCompteRow,
  decryptPayloadAesGcm,
  deriveSubkeys,
  encryptCompteRow,
  encryptPayloadAesGcm,
  generateMasterKey,
  matchesBloomMaskHex,
  padPlaintextTo64Bytes,
  parseMasterKeyHex,
  unpadPlaintextUtf8,
  zeroizeBuffer,
  zeroizeDerivedKeySet,
} from "../src/index.js";
import {
  decryptCompteRowWeb,
  deriveSubkeysWebCrypto,
  encryptCompteRowWeb,
} from "../src/browser.js";

describe("@blind-db/crypto — HKDF-SHA256, 64B Padding & Versioned Multi-Tenant AAD", () => {
  const masterKey = parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX);
  const keys = deriveSubkeys(masterKey);

  it("derives 3 distinct 256-bit subkeys (K_enc, K_idx, K_range) via HKDF-SHA256", () => {
    expect(keys.kEnc.byteLength).toBe(32);
    expect(keys.kIdx.byteLength).toBe(32);
    expect(keys.kRange.byteLength).toBe(32);

    const encHex = Buffer.from(keys.kEnc).toString("hex");
    const idxHex = Buffer.from(keys.kIdx).toString("hex");
    const rangeHex = Buffer.from(keys.kRange).toString("hex");

    expect(encHex).not.toBe(idxHex);
    expect(encHex).not.toBe(rangeHex);
    expect(idxHex).not.toBe(rangeHex);
    expect(encHex).not.toBe(DEFAULT_DEMO_MASTER_KEY_HEX);
  });

  it("applies strict 64-byte block padding before AES-256-GCM to mask exact plaintext sizes", () => {
    const shortA = "Abidjan"; // 7 bytes
    const shortB = "Yamoussoukro — Compte Trésorerie Entreprise"; // 45 bytes
    const paddedA = padPlaintextTo64Bytes(shortA);
    const paddedB = padPlaintextTo64Bytes(shortB);

    expect(paddedA.byteLength).toBe(PADDING_BLOCK_BYTES);
    expect(paddedB.byteLength).toBe(PADDING_BLOCK_BYTES);
    expect(unpadPlaintextUtf8(paddedA)).toBe(shortA);
    expect(unpadPlaintextUtf8(paddedB)).toBe(shortB);

    const encA = encryptPayloadAesGcm(shortA, keys.kEnc, "comptes", "row_1", "banque_a", 1);
    const encB = encryptPayloadAesGcm(shortB, keys.kEnc, "comptes", "row_2", "banque_a", 1);

    const bytesA = Buffer.from(encA.ciphertext_b64, "base64").byteLength;
    const bytesB = Buffer.from(encB.ciphertext_b64, "base64").byteLength;
    expect(bytesA).toBe(64);
    expect(bytesB).toBe(64);
    expect(bytesA).toBe(bytesB);

    // Every encrypted seed account ciphertext must be an exact multiple of 64 bytes
    for (const acc of INITIAL_COMPTES_SEED) {
      const { encryptedRow } = encryptCompteRow(acc, keys);
      const len = Buffer.from(encryptedRow.ciphertext_b64, "base64").byteLength;
      expect(len % PADDING_BLOCK_BYTES).toBe(0);
    }

    expect(
      decryptPayloadAesGcm(encA, keys.kEnc, "comptes", "row_1", "banque_a", 1),
    ).toBe(shortA);
  });

  it("encrypts and decrypts an account row accurately with random IVs", () => {
    const sample = INITIAL_COMPTES_SEED[0]!;
    const first = encryptCompteRow(sample, keys);
    const second = encryptCompteRow(sample, keys);

    expect(first.encryptedRow.iv_b64).not.toBe(second.encryptedRow.iv_b64);
    expect(first.encryptedRow.ciphertext_b64).not.toBe(
      second.encryptedRow.ciphertext_b64,
    );
    expect(first.encryptedRow.ciphertext_b64).not.toContain("Kouassi");
    expect(first.encryptedRow.ciphertext_b64).not.toContain("Abidjan");

    const decrypted = decryptCompteRow(first.encryptedRow, keys);
    expect(decrypted).toEqual(first.plaintext);
  });

  it("guarantees decryption failure with a wrong Master Key", () => {
    const sample = INITIAL_COMPTES_SEED[0]!;
    const { encryptedRow } = encryptCompteRow(sample, keys);

    const wrongKeys = deriveSubkeys(generateMasterKey());
    expect(() => decryptCompteRow(encryptedRow, wrongKeys)).toThrow(
      BlindDecryptionError,
    );
  });

  it("guarantees decryption failure if an attacker swaps ciphertexts between two rows (AAD verification)", () => {
    const rowA = encryptCompteRow(INITIAL_COMPTES_SEED[0]!, keys).encryptedRow;
    const rowB = encryptCompteRow(INITIAL_COMPTES_SEED[1]!, keys).encryptedRow;

    const swappedRowA = {
      ...rowA,
      ciphertext_b64: rowB.ciphertext_b64,
      iv_b64: rowB.iv_b64,
      auth_tag_b64: rowB.auth_tag_b64,
    };

    expect(() => decryptCompteRow(swappedRowA, keys)).toThrow(
      BlindDecryptionError,
    );
  });

  it("enforces strict multi-tenant cryptographic isolation and prevents key_version downgrade", () => {
    const bankKeys = deriveSubkeys(parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX));
    const clinicKeys = deriveSubkeys(parseMasterKeyHex(DEFAULT_CLINIQUE_B_KEY_HEX));

    const { encryptedRow: clinicRow } = encryptCompteRow(
      CLINIQUE_B_SEED[0]!,
      clinicKeys,
      { table: "comptes", tenantId: "clinique_b", keyVersion: 2 },
    );

    // 1. Tenant A cannot decrypt Tenant B's row directly
    expect(() =>
      decryptCompteRow(clinicRow, bankKeys, {
        table: "comptes",
        expectedTenantId: "banque_a",
      }),
    ).toThrow(BlindDecryptionError);

    // 2. Even if compromised server lies and rewrites tenant_id -> "banque_a", AAD rejects it
    expect(() =>
      decryptCompteRow(
        { ...clinicRow, tenant_id: "banque_a" },
        bankKeys,
        { table: "comptes", expectedTenantId: "banque_a" },
      ),
    ).toThrow(BlindDecryptionError);

    // 3. Even with the legitimate clinic key, downgrading key_version 2 -> 1 fails AAD!
    expect(() =>
      decryptCompteRow({ ...clinicRow, key_version: 1 }, clinicKeys, {
        table: "comptes",
        expectedTenantId: "clinique_b",
      }),
    ).toThrow(BlindDecryptionError);

    // 4. Legitimate tenant + version succeeds
    const plain = decryptCompteRow(clinicRow, clinicKeys, {
      table: "comptes",
      expectedTenantId: "clinique_b",
    });
    expect(plain.id).toBe(CLINIQUE_B_SEED[0]!.id);
  });

  it("supports Envelope Encryption (LocalEnvKeyProvider + AwsKmsKeyProvider stub) & zeroizes key buffers", async () => {
    const providerA = new LocalEnvKeyProvider({
      kekHex: "11".repeat(32),
    });
    const providerWrongKek = new LocalEnvKeyProvider({
      kekHex: "22".repeat(32),
    });

    const keyring = new TenantEnvelopeKeyring(providerA);
    const v1Env = await keyring.ensureTenantInitialized("banque_a");
    expect(v1Env.keyVersion).toBe(1);
    expect(v1Env.tenantId).toBe("banque_a");

    // Wrong KEK cannot unwrap DEK
    await expect(providerWrongKek.unwrapDek(v1Env)).rejects.toThrow(
      /Envelope DEK unwrap failed/,
    );

    // Tampering tenantId in envelope fails KEK AAD verification
    await expect(
      providerA.unwrapDek({ ...v1Env, tenantId: "clinique_b" }),
    ).rejects.toThrow(/Envelope DEK unwrap failed/);

    // Rotation v1 -> v2 retains v1 and promotes v2
    const rot = await keyring.rotateTenantDek("banque_a");
    expect(rot.previousVersion).toBe(1);
    expect(rot.newVersion).toBe(2);
    expect(keyring.getKnownVersions("banque_a")).toEqual([1, 2]);

    const { dek } = await keyring.unwrapTenantDek("banque_a", 2);
    const derived = deriveSubkeys(dek);
    expect(dek.some((b) => b !== 0)).toBe(true);
    zeroizeBuffer(dek);
    zeroizeDerivedKeySet(derived);
    expect(dek.every((b) => b === 0)).toBe(true);
    expect(derived.kEnc.every((b) => b === 0)).toBe(true);
    expect(derived.kIdx.every((b) => b === 0)).toBe(true);
    expect(derived.kRange.every((b) => b === 0)).toBe(true);

    // AwsKmsKeyProvider adapter verifies EncryptionContext round-trip
    let lastContext: Record<string, string> | undefined;
    const mockKms = new AwsKmsKeyProvider({
      kmsKeyId: "arn:aws:kms:eu-west-3:123456789012:key/demo-key",
      client: {
        async encrypt(params) {
          lastContext = params.EncryptionContext;
          // XOR demo stub to validate adapter plumbing
          const out = new Uint8Array(params.Plaintext.length);
          for (let i = 0; i < out.length; i += 1) out[i] = params.Plaintext[i]! ^ 0xaa;
          return { CiphertextBlob: out };
        },
        async decrypt(params) {
          expect(params.EncryptionContext).toEqual(lastContext);
          const out = new Uint8Array(params.CiphertextBlob.length);
          for (let i = 0; i < out.length; i += 1) out[i] = params.CiphertextBlob[i]! ^ 0xaa;
          return { Plaintext: out };
        },
      },
    });
    const rawDek = generateMasterKey();
    const kmsEnv = await mockKms.wrapDek("banque_a", 3, rawDek);
    expect(kmsEnv.provider).toBe("aws-kms");
    const unwrappedKms = await mockKms.unwrapDek(kmsEnv);
    expect(Buffer.from(unwrappedKms).toString("hex")).toBe(rawDek.toString("hex"));
  });

  it("maintains bit-for-bit interoperability between node:crypto and Browser WebCrypto (including 64B padding & multi-tenant AAD)", async () => {
    const webKeys = await deriveSubkeysWebCrypto(DEFAULT_DEMO_MASTER_KEY_HEX);
    expect(Buffer.from(webKeys.kEnc).toString("hex")).toBe(
      Buffer.from(keys.kEnc).toString("hex"),
    );
    expect(webKeys.fingerprint).toBe(keys.fingerprint);

    const sample = INITIAL_COMPTES_SEED[2]!;
    const nodeEncrypted = encryptCompteRow(sample, keys, {
      table: "comptes",
      tenantId: "banque_a",
      keyVersion: 2,
    });
    const decryptedByBrowser = await decryptCompteRowWeb(
      nodeEncrypted.encryptedRow,
      webKeys,
      { table: "comptes", expectedTenantId: "banque_a" },
    );
    expect(decryptedByBrowser).toEqual(nodeEncrypted.plaintext);

    const browserEncrypted = await encryptCompteRowWeb(sample, webKeys, {
      table: "comptes",
      tenantId: "banque_a",
      keyVersion: 2,
    });
    const decryptedByNode = decryptCompteRow(
      browserEncrypted.encryptedRow,
      keys,
      { table: "comptes", expectedTenantId: "banque_a" },
    );
    expect(decryptedByNode).toEqual(browserEncrypted.plaintext);
  });
});

describe("@blind-db/crypto — Blind Indexes, Bloom Filter, Integer & Date Dyadic Ranges, Rotation Queries", () => {
  const keys = deriveSubkeys(parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX));

  it("computes case- and accent-insensitive domain-separated Blind Indexes", () => {
    const idx1 = computeBlindIndex("ville", "  Bouaké ", keys.kIdx);
    const idx2 = computeBlindIndex("ville", "bouake", keys.kIdx);
    const idxDifferentCol = computeBlindIndex("statut", "bouake", keys.kIdx);

    expect(idx1).toHaveLength(64);
    expect(idx1).toBe(idx2);
    expect(idx1).not.toBe(idxDifferentCol);
  });

  it("matches keywords accurately through the 256-bit 4-HMAC encrypted Bloom filter", () => {
    const bloomHex = computeEncryptedBloomHex(
      keys.kIdx,
      "Kouassi Jean-Baptiste",
      "Trésorerie Export Cacao Plateau",
    );
    expect(bloomHex).toHaveLength(64);

    expect(
      matchesBloomMaskHex(bloomHex, computeBloomQueryMaskHex("Kouassi", keys.kIdx)),
    ).toBe(true);
    expect(
      matchesBloomMaskHex(bloomHex, computeBloomQueryMaskHex("tresorerie", keys.kIdx)),
    ).toBe(true);
    expect(
      matchesBloomMaskHex(bloomHex, computeBloomQueryMaskHex("Yamoussoukro", keys.kIdx)),
    ).toBe(false);
  });

  it("proves 100% precision on integer and UNIX date dyadic interval range covers", () => {
    const testBalances = [55_000, 499_999, 500_000, 500_001, 1_000_000, 14_850_000];
    const queryTokensGt500k = new Set(
      computeQueryRangeTokens("solde", 500_001, 0xffffffff, keys.kRange),
    );
    expect(queryTokensGt500k.size).toBeLessThanOrEqual(62);

    for (const amount of testBalances) {
      const rowTokens = computeRowRangeTokens("solde", amount, keys.kRange);
      expect(rowTokens).toHaveLength(33);
      expect(rowTokens.some((tok) => queryTokensGt500k.has(tok))).toBe(
        amount > 500_000,
      );
    }

    // UNIX date dyadic intervals
    const dateRangeTokens = new Set(
      computeQueryDateRangeTokens(
        "created_at",
        "2026-11-15T00:00:00.000Z",
        "2026-12-01T23:59:59.000Z",
        keys.kRange,
      ),
    );
    const inRange = computeRowDateRangeTokens(
      "created_at",
      "2026-11-22T10:00:00.000Z",
      keys.kRange,
    );
    const beforeRange = computeRowDateRangeTokens(
      "created_at",
      "2026-10-05T10:00:00.000Z",
      keys.kRange,
    );
    const afterRange = computeRowDateRangeTokens(
      "created_at",
      "2026-12-15T10:00:00.000Z",
      keys.kRange,
    );

    expect(inRange.some((t) => dateRangeTokens.has(t))).toBe(true);
    expect(beforeRange.some((t) => dateRangeTokens.has(t))).toBe(false);
    expect(afterRange.some((t) => dateRangeTokens.has(t))).toBe(false);
  });

  it("supports zero-downtime SQL queries across mixed v1 and v2 rows during key rotation", () => {
    const keysV1 = deriveSubkeys(parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX));
    const keysV2 = deriveSubkeys(generateMasterKey());
    const versionMap = new Map([
      [1, keysV1],
      [2, keysV2],
    ]);

    // Half the corpus on v1, half already rotated to v2
    const mixedCorpus = INITIAL_COMPTES_SEED.map((acc, idx) => {
      const ver = idx % 2 === 0 ? 1 : 2;
      const ks = ver === 1 ? keysV1 : keysV2;
      return encryptCompteRow(acc, ks, {
        table: "comptes",
        tenantId: "banque_a",
        keyVersion: ver,
      }).encryptedRow;
    });

    const sql =
      "SELECT * FROM comptes WHERE ville = 'Abidjan' AND solde > 1000000";
    const { parsed, payload } = compileEncryptedSqlQuery(
      sql,
      versionMap,
      "banque_a",
    );
    expect(payload.versioned_predicates).toHaveLength(2);

    const candidates = mixedCorpus.filter((row) => {
      const bundle = payload.versioned_predicates!.find(
        (b) => b.key_version === row.key_version,
      );
      if (!bundle) return false;
      if (bundle.blind_idx_ville && row.blind_idx_ville !== bundle.blind_idx_ville) {
        return false;
      }
      if (bundle.range_tokens) {
        const set = new Set(bundle.range_tokens);
        const rowToks = JSON.parse(row.range_tokens_json) as string[];
        if (!rowToks.some((t) => set.has(t))) return false;
      }
      return true;
    });

    const { rows } = decryptAndFilterQueryResults(
      candidates,
      parsed,
      versionMap,
      "banque_a",
    );
    const expected = INITIAL_COMPTES_SEED.filter(
      (a) => a.ville === "Abidjan" && a.solde > 1_000_000,
    ).map((a) => a.id);

    expect(rows.map((r) => r.id).sort()).toEqual(expected.sort());
  });
});
