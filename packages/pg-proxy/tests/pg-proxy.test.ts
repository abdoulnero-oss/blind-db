import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "pg";
import {
  type BlindPgWireProxy,
  type ProxyAuditEvent,
  createBlindPgProxy,
} from "../src/index.js";

describe("@blind-db/pg-proxy — Real PostgreSQL Wire Protocol v3 E2E (pg.Client)", () => {
  let proxy: BlindPgWireProxy;
  let proxyPort: number;
  const auditEvents: ProxyAuditEvent[] = [];

  beforeAll(async () => {
    proxy = createBlindPgProxy({
      host: "127.0.0.1",
      port: 0, // ephemeral OS-assigned port
      sqlitePath: ":memory:",
      onAuditEvent: (ev) => {
        auditEvents.push(ev);
      },
    });
    const started = await proxy.start();
    proxyPort = started.port;
  });

  afterAll(async () => {
    await proxy.stop();
  });

  it("accepts a real pg.Client, encrypts INSERTs transparently, returns decrypted SELECT DataRows, and stores 0 plaintext upstream", async () => {
    const client = new Client({
      host: "127.0.0.1",
      port: proxyPort,
      user: "banque_a",
      database: "banque_a",
      ssl: false,
    });

    await client.connect();
    try {
      // Handshake sanity query
      const ping = await client.query("SELECT 1");
      expect(ping.rows).toHaveLength(1);

      // Transparent encrypted INSERTs over PostgreSQL Wire Protocol v3
      const ins1 = await client.query(
        "INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Kouassi Jean-Baptiste', 'Abidjan', 'VIP', 14850000, 'Trésorerie Export Cacao')",
      );
      expect(ins1.command).toBe("INSERT");
      expect(ins1.rowCount).toBe(1);

      await client.query(
        "INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Traoré Aminata', 'Bouaké', 'Épargne', 320000, 'Épargne Commerce Textile')",
      );
      await client.query(
        "INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Diallo Moussa', 'Abidjan', 'Entreprise', 2100000, 'Logistique Portuaire Abidjan')",
      );

      // 1. Dyadic numeric range query: solde > 500000
      const resGt = await client.query(
        "SELECT * FROM comptes WHERE solde > 500000",
      );
      expect(resGt.rows).toHaveLength(2);
      expect(resGt.rows.map((r) => r.titulaire).sort()).toEqual([
        "Diallo Moussa",
        "Kouassi Jean-Baptiste",
      ]);
      expect(Number(resGt.rows[0].solde)).toBeGreaterThan(500_000);

      // 2. Exact blind index + dyadic range: ville = 'Abidjan' AND solde > 1000000
      const resAbidjan = await client.query(
        "SELECT * FROM comptes WHERE ville = 'Abidjan' AND solde > 1000000",
      );
      expect(resAbidjan.rows).toHaveLength(2);

      // 3. Encrypted Bloom keyword search: mot_cle = 'Kouassi'
      const resBloom = await client.query(
        "SELECT * FROM comptes WHERE mot_cle = 'Kouassi'",
      );
      expect(resBloom.rows).toHaveLength(1);
      expect(resBloom.rows[0].titulaire).toBe("Kouassi Jean-Baptiste");
      expect(Number(resBloom.rows[0].solde)).toBe(14_850_000);

      // 4. Dyadic BETWEEN range
      const resBetween = await client.query(
        "SELECT * FROM comptes WHERE solde BETWEEN 300000 AND 2500000",
      );
      expect(resBetween.rows.map((r) => r.titulaire).sort()).toEqual([
        "Diallo Moussa",
        "Traoré Aminata",
      ]);

      // 5. PROOF: upstream blind database stores ZERO plaintext and strict 64-byte padded ciphertexts
      const rawUpstream = await proxy.upstream.listAllEncryptedRows("banque_a");
      expect(rawUpstream).toHaveLength(3);
      const serialized = JSON.stringify(rawUpstream);
      expect(serialized).not.toContain("Kouassi");
      expect(serialized).not.toContain("Traoré");
      expect(serialized).not.toContain("Diallo");
      expect(serialized).not.toContain("Abidjan");
      expect(serialized).not.toContain("Bouaké");
      expect(serialized).not.toContain("14850000");

      for (const blob of rawUpstream) {
        const paddedBytes = Buffer.from(blob.ciphertext_b64, "base64").byteLength;
        expect(paddedBytes % 64).toBe(0);
        expect(blob.tenant_id).toBe("banque_a");
        expect(blob.key_version).toBe(1);
      }

      // 6. Verify audit events were emitted without leaking PII
      expect(auditEvents.some((e) => e.type === "KMS_DEK_UNWRAP")).toBe(true);
      expect(auditEvents.some((e) => e.type === "PROXY_SQL_INTERCEPT")).toBe(true);
      const auditJson = JSON.stringify(auditEvents);
      expect(auditJson).not.toContain("Kouassi");
      expect(auditJson).not.toContain("Abidjan");
      expect(auditJson).not.toContain("14850000");
    } finally {
      await client.end();
    }
  });

  it("isolates multiple tenants connecting concurrently to the same TCP proxy", async () => {
    const clinicClient = new Client({
      host: "127.0.0.1",
      port: proxyPort,
      user: "clinique_b",
      database: "clinique_b",
      ssl: false,
    });
    const bankClient = new Client({
      host: "127.0.0.1",
      port: proxyPort,
      user: "banque_a",
      database: "banque_a",
      ssl: false,
    });

    await clinicClient.connect();
    await bankClient.connect();
    try {
      await clinicClient.query(
        "INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Clinique Sainte-Anne', 'Abidjan', 'VIP', 6800000, 'Facturation Cardiologie')",
      );

      const clinicRows = await clinicClient.query("SELECT * FROM comptes");
      expect(clinicRows.rows).toHaveLength(1);
      expect(clinicRows.rows[0].titulaire).toBe("Clinique Sainte-Anne");

      // Banque A never sees Clinique B's records
      const bankRows = await bankClient.query("SELECT * FROM comptes");
      expect(
        bankRows.rows.some((r) => r.titulaire === "Clinique Sainte-Anne"),
      ).toBe(false);
    } finally {
      await clinicClient.end();
      await bankClient.end();
    }
  });
});
