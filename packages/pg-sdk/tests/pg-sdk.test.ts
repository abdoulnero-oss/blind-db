import { describe, expect, it } from "vitest";
import { Pool } from "pg";
import {
  BlindDecryptionError,
  LocalEnvKeyProvider,
  TenantEnvelopeKeyring,
} from "@blind-db/crypto";
import {
  type PgEncryptedStorageRow,
  type PgPoolLike,
  createBlindClient,
  defineBlindTable,
} from "../src/index.js";

interface AccountRow extends Record<string, unknown> {
  id?: string;
  titulaire: string;
  ville: string;
  statut: string;
  solde: number;
  libelle: string;
  createdAt: string;
}

/**
 * Realistic in-memory PostgreSQL 16 mock implementing `INSERT ... ON CONFLICT`,
 * `SELECT` with multi-version `blind_exact @>` + `range_tokens &&`, `UPDATE` rotation,
 * and `GROUP BY key_version` so `@blind-db/pg` is thoroughly tested without Docker.
 */
class MockPgPool implements PgPoolLike {
  public readonly executedSql: string[] = [];
  public readonly tables = new Map<string, Map<string, PgEncryptedStorageRow>>();
  public forceLeakForeignRowOnNextSelect = false;

  private getTable(name: string): Map<string, PgEncryptedStorageRow> {
    let tbl = this.tables.get(name);
    if (!tbl) {
      tbl = new Map();
      this.tables.set(name, tbl);
    }
    return tbl;
  }

  public async query<R = Record<string, unknown>>(
    text: string,
    values: unknown[] = [],
  ): Promise<{ rows: R[]; rowCount: number }> {
    const sql = text.trim();
    this.executedSql.push(sql);

    if (/^CREATE\s+(TABLE|INDEX)/i.test(sql)) {
      return { rows: [], rowCount: 0 };
    }

    const insertMatch = /^INSERT\s+INTO\s+([a-z0-9_]+)/i.exec(sql);
    if (insertMatch) {
      const tbl = this.getTable(insertMatch[1]!);
      const row: PgEncryptedStorageRow = {
        id: String(values[0]),
        tenant_id: String(values[1]),
        key_version: Number(values[2]),
        ciphertext_b64: String(values[3]),
        iv_b64: String(values[4]),
        auth_tag_b64: String(values[5]),
        blind_exact: JSON.parse(String(values[6])) as Record<string, string>,
        bloom_hex: String(values[7]),
        range_tokens: [...(values[8] as string[])],
        created_at: new Date().toISOString(),
      };
      tbl.set(row.id, row);
      return { rows: [], rowCount: 1 };
    }

    const updateMatch = /^UPDATE\s+([a-z0-9_]+)/i.exec(sql);
    if (updateMatch) {
      const tbl = this.getTable(updateMatch[1]!);
      const id = String(values[7]);
      const tenantId = String(values[8]);
      const expectedOldVersion = Number(values[9]);
      const existing = tbl.get(id);
      if (
        existing &&
        existing.tenant_id === tenantId &&
        existing.key_version === expectedOldVersion
      ) {
        tbl.set(id, {
          ...existing,
          key_version: Number(values[0]),
          ciphertext_b64: String(values[1]),
          iv_b64: String(values[2]),
          auth_tag_b64: String(values[3]),
          blind_exact: JSON.parse(String(values[4])) as Record<string, string>,
          bloom_hex: String(values[5]),
          range_tokens: [...(values[6] as string[])],
        });
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }

    const countMatch =
      /^SELECT\s+COUNT\(\*\)::int\s+AS\s+total\s+FROM\s+([a-z0-9_]+)/i.exec(sql);
    if (countMatch) {
      const tbl = this.getTable(countMatch[1]!);
      const tenantId = String(values[0]);
      const belowVersion = Number(values[1]);
      const total = Array.from(tbl.values()).filter(
        (r) => r.tenant_id === tenantId && r.key_version < belowVersion,
      ).length;
      return { rows: [{ total } as unknown as R], rowCount: 1 };
    }

    const breakdownMatch =
      /^SELECT\s+key_version,\s*COUNT\(\*\)::int\s+AS\s+count\s+FROM\s+([a-z0-9_]+)/i.exec(
        sql,
      );
    if (breakdownMatch) {
      const tbl = this.getTable(breakdownMatch[1]!);
      const tenantId = String(values[0]);
      const counts = new Map<number, number>();
      for (const r of tbl.values()) {
        if (r.tenant_id === tenantId) {
          counts.set(r.key_version, (counts.get(r.key_version) ?? 0) + 1);
        }
      }
      const rows = Array.from(counts.entries())
        .sort((a, b) => a[0] - b[0])
        .map(([key_version, count]) => ({ key_version, count }) as unknown as R);
      return { rows, rowCount: rows.length };
    }

    const selectMatch = /FROM\s+([a-z0-9_]+)/i.exec(sql);
    if (selectMatch) {
      const tbl = this.getTable(selectMatch[1]!);
      const tenantId = String(values[0]);

      // Rotation batch query: WHERE tenant_id = $1 AND key_version < $2 ORDER BY id ASC LIMIT $3
      if (/key_version\s*<\s*\$2/i.test(sql)) {
        const maxVer = Number(values[1]);
        const limit = Number(values[2]);
        const matched = Array.from(tbl.values())
          .filter((r) => r.tenant_id === tenantId && r.key_version < maxVer)
          .sort((a, b) => a.id.localeCompare(b.id))
          .slice(0, limit);
        return { rows: matched as unknown as R[], rowCount: matched.length };
      }

      // Optional attack simulation: compromised server returns another tenant's row!
      if (this.forceLeakForeignRowOnNextSelect) {
        this.forceLeakForeignRowOnNextSelect = false;
        const foreign = Array.from(tbl.values()).find(
          (r) => r.tenant_id !== tenantId,
        );
        if (foreign) {
          return { rows: [foreign as unknown as R], rowCount: 1 };
        }
      }

      // Evaluate PostgreSQL multi-version WHERE clauses (`blind_exact @>` and `range_tokens &&`)
      const wherePart = sql.split(/WHERE/i)[1] ?? "";
      const orGroups = wherePart.match(/\([^()]*key_version\s*=\s*\$\d+[^()]*\)/g) ?? [];

      const matched = Array.from(tbl.values()).filter((row) => {
        if (row.tenant_id !== tenantId) return false;
        if (orGroups.length === 0) return true;

        return orGroups.some((group) => {
          if (/\bFALSE\b/.test(group)) return false;

          const kvMatch = /key_version\s*=\s*\$(\d+)/.exec(group);
          if (kvMatch) {
            const expectedKv = Number(values[Number(kvMatch[1]) - 1]);
            if (row.key_version !== expectedKv) return false;
          }

          const exactMatch = /blind_exact\s*@>\s*\$(\d+)::jsonb/.exec(group);
          if (exactMatch) {
            const required = JSON.parse(
              String(values[Number(exactMatch[1]) - 1]),
            ) as Record<string, string>;
            for (const [k, v] of Object.entries(required)) {
              if (row.blind_exact[k] !== v) return false;
            }
          }

          const rangeMatches = Array.from(
            group.matchAll(/range_tokens\s*&&\s*\$(\d+)::text\[\]/g),
          );
          for (const rm of rangeMatches) {
            const queryTokens = new Set(values[Number(rm[1]) - 1] as string[]);
            if (!row.range_tokens.some((t) => queryTokens.has(t))) {
              return false;
            }
          }

          return true;
        });
      });

      return { rows: matched as unknown as R[], rowCount: matched.length };
    }

    return { rows: [], rowCount: 0 };
  }
}

describe("@blind-db/pg — Declarative PostgreSQL 16 SDK (Unit & Mock Pool)", () => {
  const comptesTable = defineBlindTable<AccountRow>({
    name: "comptes_blind",
    exactFields: ["ville", "statut"],
    keywordFields: ["titulaire", "libelle"],
    rangeFields: { solde: "integer", createdAt: "date" },
  });

  it("generates PostgreSQL 16 migration SQL with TEXT[] and GIN index on range_tokens", () => {
    const ddl = comptesTable.generateMigrationSql();
    expect(ddl).toContain("CREATE TABLE IF NOT EXISTS comptes_blind");
    expect(ddl).toContain("tenant_id TEXT NOT NULL");
    expect(ddl).toContain("key_version INTEGER NOT NULL DEFAULT 1");
    expect(ddl).toContain("range_tokens TEXT[] NOT NULL");
    expect(ddl).toContain("USING GIN (range_tokens)");
    expect(ddl).toContain("USING GIN (blind_exact)");
  });

  it("inserts encrypted rows with 64B padding and queries exact, keyword, integer range, and date range", async () => {
    const pool = new MockPgPool();
    const keyProvider = new LocalEnvKeyProvider({ kekHex: "aa".repeat(32) });
    const client = createBlindClient({
      pool,
      keyProvider,
      tenantId: "banque_a",
    });

    const comptes = client.table(comptesTable);
    await comptes.ensureTable();

    await comptes.insert({
      id: "row_pg_01",
      titulaire: "Kouassi Jean-Baptiste",
      ville: "Abidjan",
      statut: "VIP",
      solde: 14_850_000,
      libelle: "Trésorerie Export Cacao",
      createdAt: "2026-11-22T10:00:00.000Z",
    });
    await comptes.insert({
      id: "row_pg_02",
      titulaire: "Traoré Aminata",
      ville: "Bouaké",
      statut: "Épargne",
      solde: 320_000,
      libelle: "Épargne Commerce Textile",
      createdAt: "2026-10-12T08:00:00.000Z",
    });
    await comptes.insert({
      id: "row_pg_03",
      titulaire: "Diallo Moussa",
      ville: "Abidjan",
      statut: "Entreprise",
      solde: 2_100_000,
      libelle: "Logistique Portuaire",
      createdAt: "2026-11-28T15:30:00.000Z",
    });

    // Verify stored ciphertext in mock PG has 64B padding and zero cleartext
    const stored = pool.tables.get("comptes_blind")!.get("row_pg_01")!;
    expect(Buffer.from(stored.ciphertext_b64, "base64").byteLength % 64).toBe(0);
    expect(JSON.stringify(stored)).not.toContain("Kouassi");
    expect(JSON.stringify(stored)).not.toContain("Abidjan");

    // 1. Exact + integer range
    const abidjanRich = await comptes.findWhere({
      exact: { ville: "Abidjan" },
      range: { solde: { gt: 1_000_000 } },
    });
    expect(abidjanRich.map((r) => r.id).sort()).toEqual(["row_pg_01", "row_pg_03"]);

    // 2. Keyword (Bloom filter)
    const kouassi = await comptes.findWhere({ keyword: "Kouassi" });
    expect(kouassi.map((r) => r.id)).toEqual(["row_pg_01"]);

    // 3. UNIX date dyadic range
    const recent = await comptes.findWhere({
      range: { createdAt: { gte: "2026-11-20T00:00:00.000Z" } },
    });
    expect(recent.map((r) => r.id).sort()).toEqual(["row_pg_01", "row_pg_03"]);
  });

  it("enforces strict multi-tenant isolation even if PostgreSQL leaks another tenant's row", async () => {
    const pool = new MockPgPool();
    const keyProvider = new LocalEnvKeyProvider({ kekHex: "bb".repeat(32) });
    const sharedKeyring = new TenantEnvelopeKeyring(keyProvider);

    const bankClient = createBlindClient({
      pool,
      keyProvider,
      tenantId: "banque_a",
      keyring: sharedKeyring,
    }).table(comptesTable);

    const clinicClient = createBlindClient({
      pool,
      keyProvider,
      tenantId: "clinique_b",
      keyring: sharedKeyring,
    }).table(comptesTable);

    await bankClient.insert({
      id: "row_bank_1",
      titulaire: "Kouassi Banque",
      ville: "Abidjan",
      statut: "VIP",
      solde: 5_000_000,
      libelle: "Compte Banque A",
      createdAt: "2026-11-20T10:00:00.000Z",
    });

    await clinicClient.insert({
      id: "row_clinic_1",
      titulaire: "Patient Confidentiel B",
      ville: "Abidjan",
      statut: "VIP",
      solde: 4_500_000,
      libelle: "Dossier Cardiologie Clinique B",
      createdAt: "2026-11-21T10:00:00.000Z",
    });

    // Normal query returns only each tenant's own rows
    expect((await bankClient.findWhere()).map((r) => r.id)).toEqual(["row_bank_1"]);
    expect((await clinicClient.findWhere()).map((r) => r.id)).toEqual(["row_clinic_1"]);

    // Compromised server returns Clinic B's row when Bank A queries -> MUST reject!
    pool.forceLeakForeignRowOnNextSelect = true;
    await expect(bankClient.findWhere()).rejects.toThrow(BlindDecryptionError);
  });

  it("rotates keys progressively from v1 to v2 in batches without losing any queries", async () => {
    const pool = new MockPgPool();
    const keyProvider = new LocalEnvKeyProvider({ kekHex: "cc".repeat(32) });
    const comptes = createBlindClient({
      pool,
      keyProvider,
      tenantId: "banque_a",
    }).table(comptesTable);

    for (let i = 1; i <= 5; i += 1) {
      await comptes.insert({
        id: `row_rot_${i}`,
        titulaire: `Titulaire ${i}`,
        ville: i % 2 === 0 ? "Abidjan" : "Bouaké",
        statut: "VIP",
        solde: i * 1_000_000,
        libelle: `Compte rotation ${i}`,
        createdAt: "2026-11-20T09:00:00.000Z",
      });
    }

    const beforeBreakdown = await comptes.getKeyVersionBreakdown();
    expect(beforeBreakdown).toEqual([{ keyVersion: 1, count: 5 }]);

    const progressEvents: number[] = [];
    const rotResult = await comptes.rotateKeys({
      batchSize: 2,
      onProgress: (p) => {
        progressEvents.push(p.rotatedRows);
      },
    });

    expect(rotResult.previousVersion).toBe(1);
    expect(rotResult.newVersion).toBe(2);
    expect(rotResult.rotatedRows).toBe(5);
    expect(rotResult.batches).toBe(3); // 2 + 2 + 1
    expect(progressEvents).toEqual([2, 4, 5]);

    const afterBreakdown = await comptes.getKeyVersionBreakdown();
    expect(afterBreakdown).toEqual([{ keyVersion: 2, count: 5 }]);

    // Queries immediately work seamlessly on v2 with updated blind indexes & range tokens!
    const found = await comptes.findWhere({
      exact: { ville: "Abidjan" },
      range: { solde: { gte: 2_000_000 } },
    });
    expect(found.map((r) => r.id).sort()).toEqual(["row_rot_2", "row_rot_4"]);
  });
});

// Live PostgreSQL 16 integration tests — automatically skipped cleanly when DATABASE_URL is absent
describe.skipIf(!process.env["DATABASE_URL"])(
  "@blind-db/pg — Live PostgreSQL 16 Integration (DATABASE_URL)",
  () => {
    it("creates GIN-indexed table, inserts, queries, and rotates v1 -> v2 on live Postgres 16", async () => {
      const pool = new Pool({ connectionString: process.env["DATABASE_URL"] });
      const tableName = `blind_it_${Date.now().toString(36)}`;
      try {
        const keyProvider = new LocalEnvKeyProvider();
        const client = createBlindClient({
          pool,
          keyProvider,
          tenantId: "it_banque_a",
        });
        const tbl = client.defineBlindTable<AccountRow>({
          name: tableName,
          exactFields: ["ville", "statut"],
          keywordFields: ["titulaire", "libelle"],
          rangeFields: { solde: "integer", createdAt: "date" },
        });
        await tbl.ensureTable();
        await tbl.insert({
          id: "pg_live_1",
          titulaire: "Kouassi Live",
          ville: "Abidjan",
          statut: "VIP",
          solde: 2_500_000,
          libelle: "Test intégration PG16",
          createdAt: "2026-11-25T10:00:00.000Z",
        });

        const hits = await tbl.findWhere({
          exact: { ville: "Abidjan" },
          range: { solde: { gt: 1_000_000 } },
        });
        expect(hits).toHaveLength(1);
        expect(hits[0]!.titulaire).toBe("Kouassi Live");

        const rot = await tbl.rotateKeys({ batchSize: 10 });
        expect(rot.newVersion).toBe(2);
        expect(rot.rotatedRows).toBe(1);
      } finally {
        await pool.query(`DROP TABLE IF EXISTS ${tableName}`);
        await pool.end();
      }
    });
  },
);
