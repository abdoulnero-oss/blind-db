import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  BlindDecryptionError,
  CLINIQUE_B_SEED,
  DEFAULT_CLINIQUE_B_KEY_HEX,
  DEFAULT_DEMO_MASTER_KEY_HEX,
  INITIAL_COMPTES_SEED,
  compileEncryptedSqlQuery,
  decryptAndFilterQueryResults,
  decryptCompteRow,
  deriveSubkeys,
  encryptCompteRow,
  generateMasterKey,
  parseMasterKeyHex,
} from "@blind-db/crypto";
import { BlindSqliteStore } from "../src/store.js";

describe("@blind-db/server — Blind SQLite Store, Multi-Tenant Isolation, Key Rotation & Zero-Leak Dump", () => {
  const bankKeysV1 = deriveSubkeys(parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX));
  const clinicKeysV1 = deriveSubkeys(parseMasterKeyHex(DEFAULT_CLINIQUE_B_KEY_HEX));
  let store: BlindSqliteStore;

  beforeAll(async () => {
    store = new BlindSqliteStore(":memory:");
    await store.init();

    const bankBatch = INITIAL_COMPTES_SEED.map(
      (acc) =>
        encryptCompteRow(acc, bankKeysV1, {
          table: "comptes",
          tenantId: "banque_a",
          keyVersion: 1,
        }).encryptedRow,
    );
    const clinicBatch = CLINIQUE_B_SEED.map(
      (acc) =>
        encryptCompteRow(acc, clinicKeysV1, {
          table: "comptes",
          tenantId: "clinique_b",
          keyVersion: 1,
        }).encryptedRow,
    );

    await store.insertBatch([...bankBatch, ...clinicBatch]);
  });

  afterAll(async () => {
    await store.close();
  });

  it("stores multi-tenant encrypted accounts in SQLite and extracts 0/33 readable records on raw SQL dump", async () => {
    expect(await store.countRows()).toBe(33);
    expect(await store.countRows("banque_a")).toBe(25);
    expect(await store.countRows("clinique_b")).toBe(8);

    const dump = await store.generateRawSqlDump();
    expect(dump.totalRows).toBe(33);
    expect(dump.readableRecordsExtracted).toBe(0);
    expect(dump.sqlDump).toContain("CREATE TABLE encrypted_rows");
    expect(dump.sqlDump).not.toContain("Abidjan");
    expect(dump.sqlDump).not.toContain("Kouassi");
    expect(dump.sqlDump).not.toContain("Cardiologie");
    expect(dump.sqlDump).not.toContain("14850000");
  });

  it("executes tenant-scoped indexed blind queries in milliseconds with 100% accuracy", async () => {
    const { parsed, payload } = compileEncryptedSqlQuery(
      "SELECT * FROM comptes WHERE ville = 'Abidjan' AND solde > 1000000",
      bankKeysV1,
      "banque_a",
    );

    const { rows: encryptedMatches, serverExecMs } =
      await store.executeBlindQuery(payload);
    expect(serverExecMs).toBeLessThan(50);
    expect(encryptedMatches.every((r) => r.tenant_id === "banque_a")).toBe(true);

    const { rows: decrypted } = decryptAndFilterQueryResults(
      encryptedMatches,
      parsed,
      bankKeysV1,
      "banque_a",
    );

    const expected = INITIAL_COMPTES_SEED.filter(
      (a) => a.ville === "Abidjan" && a.solde > 1_000_000,
    );
    expect(decrypted).toHaveLength(expected.length);
  });

  it("supports progressive v1 -> v2 batch rotation on server with zero query downtime", async () => {
    const rotStore = new BlindSqliteStore(":memory:");
    try {
      const bankRowsV1 = INITIAL_COMPTES_SEED.slice(0, 6).map(
        (acc) =>
          encryptCompteRow(acc, bankKeysV1, {
            table: "comptes",
            tenantId: "banque_a",
            keyVersion: 1,
          }).encryptedRow,
      );
      await rotStore.insertBatch(bankRowsV1);

      const bankKeysV2 = deriveSubkeys(generateMasterKey());
      const versionMap = new Map([
        [1, bankKeysV1],
        [2, bankKeysV2],
      ]);

      // Rotate only first 3 rows to v2 -> mixed state (3 on v1, 3 on v2)
      const rotatedHalf = INITIAL_COMPTES_SEED.slice(0, 3).map(
        (acc) =>
          encryptCompteRow(acc, bankKeysV2, {
            table: "comptes",
            tenantId: "banque_a",
            keyVersion: 2,
          }).encryptedRow,
      );
      await rotStore.updateRotatedBatch(rotatedHalf);

      const stats = await rotStore.getKeyVersionStats("banque_a");
      expect(stats).toEqual([
        { tenant_id: "banque_a", key_version: 1, count: 3 },
        { tenant_id: "banque_a", key_version: 2, count: 3 },
      ]);

      const { parsed, payload } = compileEncryptedSqlQuery(
        "SELECT * FROM comptes WHERE solde > 500000",
        versionMap,
        "banque_a",
      );
      const { rows } = await rotStore.executeBlindQuery(payload);
      const { rows: decrypted } = decryptAndFilterQueryResults(
        rows,
        parsed,
        versionMap,
        "banque_a",
      );

      const expected = INITIAL_COMPTES_SEED.slice(0, 6).filter(
        (a) => a.solde > 500_000,
      );
      expect(decrypted).toHaveLength(expected.length);
    } finally {
      await rotStore.close();
    }
  });

  it("detects server-side row-swap tampering immediately via AAD = table:rowId:tenantId:keyVersion", async () => {
    const isolatedStore = new BlindSqliteStore(":memory:");
    try {
      const r1 = encryptCompteRow(INITIAL_COMPTES_SEED[0]!, bankKeysV1).encryptedRow;
      const r2 = encryptCompteRow(INITIAL_COMPTES_SEED[1]!, bankKeysV1).encryptedRow;
      await isolatedStore.insertBatch([r1, r2]);

      isolatedStore.tamperSwapTwoRows(r1.id, r2.id);

      const tamperedRows = await isolatedStore.listAllEncryptedRows();
      expect(() => {
        for (const row of tamperedRows) {
          decryptCompteRow(row, bankKeysV1);
        }
      }).toThrow(BlindDecryptionError);
    } finally {
      await isolatedStore.close();
    }
  });
});

describe("@blind-db/server — KMS Audit Engine & Strict PII Scrubbing", () => {
  it("scrubs all sensitive PII (names, cities, balances, keys, raw SQL) and guarantees 0 plaintext leaks", async () => {
    const { KmsAuditEngine } = await import("../src/audit.js");
    const engine = new KmsAuditEngine();

    const scrubbed = engine.record({
      type: "PROXY_SQL_INTERCEPT",
      tenantId: "banque_a",
      source: "pg-wire-proxy",
      operation: "SELECT",
      latencyMs: 3.25,
      // Deliberately inject forbidden fields + sensitive text to prove scrubbing works
      titulaire: "Kouassi Jean-Baptiste",
      ville: "Abidjan",
      solde: 14850000,
      masterKey: "7b4e9a1c3f8d2065b4a8c1e7930d5f2a6c8e1b4d7a0f3c9e2b5d8a1f4c7e0b3d",
      details:
        "Requête pour Kouassi à Abidjan (14 850 000 FCFA, CI93-0142-1111-2222) WHERE ville = 'Abidjan'",
    });

    const serialized = JSON.stringify(scrubbed);
    expect(serialized).not.toContain("Kouassi");
    expect(serialized).not.toContain("Abidjan");
    expect(serialized).not.toContain("14 850 000 FCFA");
    expect(serialized).not.toContain("CI93-0142-1111-2222");
    expect(serialized).not.toContain("7b4e9a1c3f8d2065");
    expect(scrubbed.details).toContain("[REDACTED_PII]");
    expect(scrubbed.scrubbedFieldsCount).toBeGreaterThan(0);

    engine.record({
      type: "KMS_DEK_UNWRAP",
      tenantId: "banque_a",
      latencyMs: 1.1,
      details: "Unwrap DEK v1",
    });
    engine.record({
      type: "CROSS_TENANT_BLOCKED",
      tenantId: "clinique_b",
      targetTenantId: "banque_a",
      rowId: "row_abc123",
      latencyMs: 0.9,
      details: "AAD mismatch blocked",
    });

    const snap = engine.getSnapshot("sqlite", {
      host: "127.0.0.1",
      port: 5433,
      online: true,
      protocol: "PostgreSQL Wire v3",
      upstreamEngine: "sqlite",
    });

    expect(snap.scrubbingStats.plaintextLeaksDetected).toBe(0);
    expect(snap.scrubbingStats.totalRedactionsApplied).toBeGreaterThan(0);
    expect(snap.latencyStats.sampleCount).toBe(3);
    expect(snap.latencyStats.p50Ms).toBeGreaterThan(0);
    expect(snap.latencyStats.p95Ms).toBeGreaterThanOrEqual(snap.latencyStats.p50Ms);

    const bankCounters = snap.perTenantCounters.find((c) => c.tenantId === "banque_a")!;
    const clinicCounters = snap.perTenantCounters.find((c) => c.tenantId === "clinique_b")!;
    expect(bankCounters.proxyIntercepts).toBe(1);
    expect(bankCounters.dekUnwraps).toBe(1);
    expect(clinicCounters.crossTenantBlocked).toBe(1);
  });
});
