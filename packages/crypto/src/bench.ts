import { performance } from "node:perf_hooks";
import {
  DEFAULT_DEMO_MASTER_KEY_HEX,
  INITIAL_COMPTES_SEED,
  compileEncryptedSqlQuery,
  decryptAndFilterQueryResults,
  deriveSubkeys,
  encryptCompteRow,
  matchesBloomMaskHex,
  parseMasterKeyHex,
  zeroizeDerivedKeySet,
} from "./index.js";

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return sorted[idx]!;
}

function summarize(samples: number[]): { p50: number; p95: number; mean: number } {
  const sorted = [...samples].sort((a, b) => a - b);
  const mean = sorted.reduce((acc, v) => acc + v, 0) / Math.max(1, sorted.length);
  return {
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    mean,
  };
}

function benchScale(rowCount: number): void {
  const masterKey = parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX);
  const keys = deriveSubkeys(masterKey);

  // 1. Measure per-row encryption latencies (sampled individually) + build encrypted dataset
  const encryptRowSamples: number[] = [];
  const encryptedRows = new Array(rowCount);

  const tCorpus0 = performance.now();
  for (let idx = 0; idx < rowCount; idx += 1) {
    const base = INITIAL_COMPTES_SEED[idx % INITIAL_COMPTES_SEED.length]!;
    const dayOffset = idx % 28;
    const createdAt = `2026-11-${String(1 + dayOffset).padStart(2, "0")}T10:00:00.000Z`;
    const t0 = performance.now();
    const { encryptedRow } = encryptCompteRow(
      {
        ...base,
        id: `bench_${rowCount}_${idx}`,
        solde: base.solde + ((idx * 13_750) % 5_000_000),
        createdAt,
      },
      keys,
      { table: "comptes", tenantId: "banque_a", keyVersion: 1 },
    );
    const dt = performance.now() - t0;
    encryptRowSamples.push(dt);
    encryptedRows[idx] = encryptedRow;
  }
  const totalEncryptMs = performance.now() - tCorpus0;
  const encStats = summarize(encryptRowSamples);

  // Build GIN-equivalent inverted index on range tokens + exact city index
  const rangeIndex = new Map<string, number[]>();
  const villeIndex = new Map<string, Set<number>>();
  for (let i = 0; i < encryptedRows.length; i += 1) {
    const r = encryptedRows[i];
    const vSet = villeIndex.get(r.blind_idx_ville);
    if (vSet) vSet.add(i);
    else villeIndex.set(r.blind_idx_ville, new Set([i]));

    const tokens = JSON.parse(r.range_tokens_json) as string[];
    for (const tok of tokens) {
      const list = rangeIndex.get(tok);
      if (list) list.push(i);
      else rangeIndex.set(tok, [i]);
    }
  }

  const queries = [
    {
      label: "Exact + Int Range (Abidjan AND solde > 1M)",
      sql: "SELECT * FROM comptes WHERE ville = 'Abidjan' AND solde > 1000000",
    },
    {
      label: "UNIX Date Range (created_at >= '2026-11-25')",
      sql: "SELECT * FROM comptes WHERE created_at >= '2026-11-25'",
    },
    {
      label: "Bloom Keyword (mot_cle = 'Kouassi')",
      sql: "SELECT * FROM comptes WHERE mot_cle = 'Kouassi'",
    },
  ];

  const iterations = 25;

  console.log("");
  console.log("================================================================================");
  console.log(
    `blind-db Phase 2 Benchmark — ${rowCount.toLocaleString("en-US")} lignes (Padding 64o + AAD multi-tenant + GIN)`,
  );
  console.log("================================================================================");
  console.log(
    `Chiffrement par ligne : p50 = ${encStats.p50.toFixed(3)} ms | p95 = ${encStats.p95.toFixed(3)} ms | Total (${rowCount} lignes) = ${totalEncryptMs.toFixed(1)} ms`,
  );
  console.log("--------------------------------------------------------------------------------");

  for (const q of queries) {
    const compileSamples: number[] = [];
    const filterSamples: number[] = [];
    const decryptSamples: number[] = [];
    const totalSamples: number[] = [];
    let matchedCount = 0;

    for (let it = 0; it < iterations; it += 1) {
      const tC0 = performance.now();
      const { parsed, payload } = compileEncryptedSqlQuery(q.sql, keys, "banque_a");
      const tCompile = performance.now() - tC0;

      const tF0 = performance.now();
      let candidateIndices: Set<number> | null = null;

      if (payload.blind_idx_ville) {
        candidateIndices = new Set(villeIndex.get(payload.blind_idx_ville) ?? []);
      }

      if (payload.range_tokens) {
        const rangeHits = new Set<number>();
        for (const tok of payload.range_tokens) {
          for (const idx of rangeIndex.get(tok) ?? []) {
            if (!candidateIndices || candidateIndices.has(idx)) {
              rangeHits.add(idx);
            }
          }
        }
        candidateIndices = rangeHits;
      }

      const pool = candidateIndices
        ? Array.from(candidateIndices).map((i) => encryptedRows[i])
        : encryptedRows;

      const serverMatches = pool.filter((row) => {
        if (
          payload.blind_idx_statut &&
          row.blind_idx_statut !== payload.blind_idx_statut
        ) {
          return false;
        }
        if (
          payload.bloom_mask_hex &&
          !matchesBloomMaskHex(row.bloom_hex, payload.bloom_mask_hex)
        ) {
          return false;
        }
        return true;
      });
      const tFilter = performance.now() - tF0;

      const tD0 = performance.now();
      const res = decryptAndFilterQueryResults(
        serverMatches,
        parsed,
        keys,
        "banque_a",
      );
      const tDecrypt = performance.now() - tD0;
      matchedCount = res.rows.length;

      compileSamples.push(tCompile);
      filterSamples.push(tFilter);
      decryptSamples.push(tDecrypt);
      totalSamples.push(tCompile + tFilter + tDecrypt);
    }

    const cS = summarize(compileSamples);
    const fS = summarize(filterSamples);
    const dS = summarize(decryptSamples);
    const tS = summarize(totalSamples);

    console.log(`Requête : ${q.label} [${matchedCount} résultats]`);
    console.log(
      `  Jetons client  : p50 = ${cS.p50.toFixed(3)} ms | p95 = ${cS.p95.toFixed(3)} ms`,
    );
    console.log(
      `  Filtrage GIN   : p50 = ${fS.p50.toFixed(3)} ms | p95 = ${fS.p95.toFixed(3)} ms`,
    );
    console.log(
      `  Déchiffrement  : p50 = ${dS.p50.toFixed(3)} ms | p95 = ${dS.p95.toFixed(3)} ms`,
    );
    console.log(
      `  TOTAL E2E      : p50 = ${tS.p50.toFixed(3)} ms | p95 = ${tS.p95.toFixed(3)} ms`,
    );
  }

  zeroizeDerivedKeySet(keys);
}

benchScale(1_000);
benchScale(10_000);
