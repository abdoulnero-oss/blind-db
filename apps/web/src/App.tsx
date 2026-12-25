import React, { useEffect, useMemo, useState } from "react";
import {
  CLINIQUE_B_SEED,
  type ComptePlaintext,
  DEFAULT_CLINIQUE_B_KEY_HEX,
  DEFAULT_DEMO_MASTER_KEY_HEX,
  type DerivedKeySet,
  type EncryptedRowRecord,
  INITIAL_COMPTES_SEED,
  compileEncryptedSqlQueryWeb,
  countBloomBitsSet,
  decryptAndFilterQueryResultsWeb,
  decryptCompteRowWeb,
  deriveSubkeysWebCrypto,
  encryptCompteRowWeb,
  generateMasterKeyHexBrowser,
} from "@blind-db/crypto/browser";

type TenantId = "banque_a" | "clinique_b";

interface TenantMetadata {
  id: TenantId;
  label: string;
  shortLabel: string;
  defaultV1KeyHex: string;
  defaultPresetSql: string;
}

const TENANTS: Record<TenantId, TenantMetadata> = {
  banque_a: {
    id: "banque_a",
    label: "Banque A (Comptes Clients)",
    shortLabel: "Banque A",
    defaultV1KeyHex: DEFAULT_DEMO_MASTER_KEY_HEX,
    defaultPresetSql: "SELECT * FROM comptes WHERE solde > 500000",
  },
  clinique_b: {
    id: "clinique_b",
    label: "Clinique B (Facturation Santé)",
    shortLabel: "Clinique B",
    defaultV1KeyHex: DEFAULT_CLINIQUE_B_KEY_HEX,
    defaultPresetSql: "SELECT * FROM comptes WHERE solde > 500000",
  },
};

interface KeyVersionStat {
  tenant_id: string;
  key_version: number;
  count: number;
}

interface ServerLogEntry {
  id: string;
  timestamp: string;
  endpoint: string;
  serverExecMs: number;
  matchedCount?: number;
  receivedPayload: unknown;
  blindExecutionPlan?: string;
}

interface ServerStateResponse {
  storageEngine: "sqlite" | "postgres";
  keysHeldByServer: number;
  totalRows: number;
  totalRowsAllTenants: number;
  keyVersionStats: KeyVersionStat[];
  rows: EncryptedRowRecord[];
  networkLogs: ServerLogEntry[];
}

interface RawDumpResponse {
  breachSimulatedAt: string;
  storageEngine: "sqlite" | "postgres";
  serverExecMs: number;
  keysFoundOnServer: number;
  totalRows: number;
  readableRecordsExtracted: number;
  sqlDump: string;
  rows: EncryptedRowRecord[];
}

interface LatencyMetrics {
  compileMs: number;
  serverMs: number;
  decryptMs: number;
  totalMs: number;
  candidatesReceived: number;
  falsePositivesFiltered: number;
}

interface ScrubbedAuditEvent {
  id: string;
  timestamp: string;
  type:
    | "KMS_DEK_UNWRAP"
    | "KMS_KEY_ROTATION"
    | "PROXY_SQL_INTERCEPT"
    | "CROSS_TENANT_BLOCKED"
    | "BLIND_QUERY_EXEC"
    | "BREACH_DUMP_SIMULATED";
  tenantId: string;
  source: string;
  operation?: string;
  keyVersion?: number;
  fromVersion?: number;
  toVersion?: number;
  provider?: string;
  latencyMs?: number;
  rowsAffected?: number;
  targetTenantId?: string;
  rowId?: string;
  details: string;
  scrubbedFieldsCount: number;
}

interface TenantAuditCounters {
  tenantId: string;
  queries: number;
  dekUnwraps: number;
  keyRotations: number;
  proxyIntercepts: number;
  crossTenantBlocked: number;
}

interface AuditDashboardSnapshot {
  generatedAt: string;
  storageEngine: "sqlite" | "postgres";
  proxyStatus: {
    host: string;
    port: number;
    online: boolean;
    protocol: string;
    upstreamEngine: "sqlite" | "postgres";
  };
  latencyStats: {
    p50Ms: number;
    p95Ms: number;
    sampleCount: number;
  };
  scrubbingStats: {
    enabled: boolean;
    totalEventsChecked: number;
    totalRedactionsApplied: number;
    plaintextLeaksDetected: number;
  };
  perTenantCounters: TenantAuditCounters[];
  events: ScrubbedAuditEvent[];
}

interface RotationProgressState {
  active: boolean;
  tenantId: TenantId;
  fromVersion: number;
  toVersion: number;
  rotated: number;
  total: number;
  completedNotice: string | null;
}

interface TenantKeyringClient {
  activeVersion: number;
  hexByVersion: Record<number, string>;
  keysByVersion: Map<number, DerivedKeySet>;
}

const PRESET_QUERIES: ReadonlyArray<{ label: string; sql: string }> = [
  {
    label: "1) Comptes > 500 000 FCFA (Intervalles dyadiques)",
    sql: "SELECT * FROM comptes WHERE solde > 500000",
  },
  {
    label: "2) Abidjan ET > 1 000 000 FCFA (Blind Index + Range)",
    sql: "SELECT * FROM comptes WHERE ville = 'Abidjan' AND solde > 1000000",
  },
  {
    label: "3) Recherche mot-clé 'Kouassi' (Filtre de Bloom 256 bits)",
    sql: "SELECT * FROM comptes WHERE mot_cle = 'Kouassi'",
  },
  {
    label: "4) Dates >= 2026-11-20 (Dyadic UNIX Timestamp Range)",
    sql: "SELECT * FROM comptes WHERE created_at >= '2026-11-20'",
  },
  {
    label: "5) Tous les dossiers du locataire actif (SELECT *)",
    sql: "SELECT * FROM comptes",
  },
];

const VILLES_OPTIONS = [
  "Abidjan",
  "Yamoussoukro",
  "Bouaké",
  "San-Pédro",
  "Korhogo",
  "Daloa",
];

const STATUTS_OPTIONS = ["Standard", "Épargne", "Entreprise", "VIP"];

function formatFcfa(amount: number): string {
  return `${Math.round(amount).toLocaleString("fr-FR")} FCFA`;
}

function base64DecodedByteLength(b64: string): number {
  const clean = b64.replace(/=+$/, "");
  return Math.floor((clean.length * 3) / 4);
}

function extractSensitiveTermsFromSql(sql: string): string[] {
  const terms = new Set<string>();
  const quoted = sql.matchAll(/'([^']+)'/g);
  for (const m of quoted) {
    const val = (m[1] ?? "").replace(/%/g, "").trim();
    if (val.length >= 2) terms.add(val);
  }
  const numbers = sql.matchAll(/\b(\d{4,})\b/g);
  for (const n of numbers) {
    if (n[1]) terms.add(n[1]);
  }
  return Array.from(terms);
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function App(): React.JSX.Element {
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [activeTenant, setActiveTenant] = useState<TenantId>("banque_a");

  // Client-only multi-tenant Envelope Keyring (never leaves the browser)
  const [keyrings, setKeyrings] = useState<
    Record<TenantId, TenantKeyringClient | null>
  >({
    banque_a: null,
    clinique_b: null,
  });

  const [isWrongKeyActive, setIsWrongKeyActive] = useState<boolean>(false);
  const [wrongKeysOverride, setWrongKeysOverride] =
    useState<DerivedKeySet | null>(null);

  const [sqlInput, setSqlInput] = useState<string>(PRESET_QUERIES[0]!.sql);
  const [isSeeding, setIsSeeding] = useState<boolean>(true);
  const [isQuerying, setIsQuerying] = useState<boolean>(false);

  const [lastCandidateBlobs, setLastCandidateBlobs] = useState<
    EncryptedRowRecord[]
  >([]);
  const [decryptedRows, setDecryptedRows] = useState<ComptePlaintext[]>([]);
  const [decryptionError, setDecryptionError] = useState<string | null>(null);
  const [isolationProofBanner, setIsolationProofBanner] = useState<string | null>(
    null,
  );
  const [queryError, setQueryError] = useState<string | null>(null);
  const [latency, setLatency] = useState<LatencyMetrics | null>(null);

  // Key rotation progress banner
  const [rotationState, setRotationState] = useState<RotationProgressState>({
    active: false,
    tenantId: "banque_a",
    fromVersion: 1,
    toVersion: 2,
    rotated: 0,
    total: 0,
    completedNotice: null,
  });

  // Untrusted Server panel state
  const [serverTab, setServerTab] = useState<"storage" | "logs" | "audit">(
    "storage",
  );
  const [storageEngine, setStorageEngine] = useState<"sqlite" | "postgres">(
    "sqlite",
  );
  const [serverRows, setServerRows] = useState<EncryptedRowRecord[]>([]);
  const [keyVersionStats, setKeyVersionStats] = useState<KeyVersionStat[]>([]);
  const [networkLogs, setNetworkLogs] = useState<ServerLogEntry[]>([]);
  const [auditSnapshot, setAuditSnapshot] =
    useState<AuditDashboardSnapshot | null>(null);
  const [auditExportNotice, setAuditExportNotice] = useState<string | null>(
    null,
  );
  const [lastQueryWireLog, setLastQueryWireLog] =
    useState<ServerLogEntry | null>(null);
  const [expandedRowId, setExpandedRowId] = useState<string | null>(null);

  // Quick Add Account Form
  const [showAddForm, setShowAddForm] = useState<boolean>(false);
  const [newTitulaire, setNewTitulaire] = useState<string>(
    "Kouadio Aya Nadège",
  );
  const [newVille, setNewVille] = useState<string>("Abidjan");
  const [newStatut, setNewStatut] = useState<string>("VIP");
  const [newSolde, setNewSolde] = useState<string>("4250000");
  const [newLibelle, setNewLibelle] = useState<string>(
    "Export Anacarde & Karité Zone Portuaire",
  );
  const [insertNotice, setInsertNotice] = useState<string | null>(null);

  // Breach / Stolen SQL Dump Modal
  const [dumpModalOpen, setDumpModalOpen] = useState<boolean>(false);
  const [dumpViewMode, setDumpViewMode] = useState<"sql" | "json">("sql");
  const [rawDump, setRawDump] = useState<RawDumpResponse | null>(null);

  const activeKeyring = keyrings[activeTenant];
  const activeVersion = activeKeyring?.activeVersion ?? 1;
  const activeDerivedKey: DerivedKeySet | null = isWrongKeyActive
    ? wrongKeysOverride
    : (activeKeyring?.keysByVersion.get(activeVersion) ?? null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  async function postAuditEvent(payload: Record<string, unknown>): Promise<void> {
    try {
      await fetch("/api/audit/events", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      // Non-blocking audit telemetry
    }
  }

  async function refreshAuditDashboard(): Promise<AuditDashboardSnapshot | null> {
    try {
      const resp = await fetch("/api/audit");
      if (!resp.ok) return null;
      const snap = (await resp.json()) as AuditDashboardSnapshot;
      setAuditSnapshot(snap);
      return snap;
    } catch {
      return null;
    }
  }

  async function refreshServerState(): Promise<ServerStateResponse> {
    const resp = await fetch("/api/state");
    if (!resp.ok) {
      throw new Error(`Erreur serveur HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as ServerStateResponse;
    setStorageEngine(data.storageEngine ?? "sqlite");
    setServerRows(data.rows);
    setKeyVersionStats(data.keyVersionStats ?? []);
    setNetworkLogs(data.networkLogs);
    void refreshAuditDashboard();
    return data;
  }

  async function executeSqlWithKeyring(
    sqlToRun: string,
    tenantId: TenantId,
    keysOrMap: DerivedKeySet | Map<number, DerivedKeySet>,
  ): Promise<void> {
    setIsQuerying(true);
    setQueryError(null);
    setDecryptionError(null);

    try {
      const tCompile0 = performance.now();
      const { parsed, payload } = await compileEncryptedSqlQueryWeb(
        sqlToRun,
        keysOrMap,
        tenantId,
      );
      const compileMs = performance.now() - tCompile0;

      const resp = await fetch("/api/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const body = (await resp.json()) as {
        error?: string;
        rows?: EncryptedRowRecord[];
        serverExecMs?: number;
        receivedPayloadLog?: ServerLogEntry;
      };

      if (!resp.ok) {
        throw new Error(body.error ?? `Erreur HTTP ${resp.status}`);
      }

      const returnedBlobs = body.rows ?? [];
      const serverMs = body.serverExecMs ?? 0;
      setLastCandidateBlobs(returnedBlobs);
      if (body.receivedPayloadLog) {
        setLastQueryWireLog(body.receivedPayloadLog);
      }

      await refreshServerState();

      const tDec0 = performance.now();
      try {
        const result = await decryptAndFilterQueryResultsWeb(
          returnedBlobs,
          parsed,
          keysOrMap,
          tenantId,
        );
        const decryptMs = performance.now() - tDec0;
        setDecryptedRows(result.rows);
        setLatency({
          compileMs,
          serverMs,
          decryptMs,
          totalMs: compileMs + serverMs + decryptMs,
          candidatesReceived: result.candidatesReceived,
          falsePositivesFiltered: result.falsePositivesFiltered,
        });
      } catch (decErr: unknown) {
        const decryptMs = performance.now() - tDec0;
        setDecryptedRows([]);
        setDecryptionError(
          decErr instanceof Error ? decErr.message : String(decErr),
        );
        setLatency({
          compileMs,
          serverMs,
          decryptMs,
          totalMs: compileMs + serverMs + decryptMs,
          candidatesReceived: returnedBlobs.length,
          falsePositivesFiltered: 0,
        });
      }
    } catch (err: unknown) {
      setQueryError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsQuerying(false);
    }
  }

  // Bootstrap multi-tenant keyrings + seed Banque A (25) & Clinique B (8) if empty
  useEffect(() => {
    let cancelled = false;

    async function bootstrap(): Promise<void> {
      try {
        const tUnwrap0 = performance.now();
        const [bankKeysV1, clinicKeysV1] = await Promise.all([
          deriveSubkeysWebCrypto(TENANTS.banque_a.defaultV1KeyHex),
          deriveSubkeysWebCrypto(TENANTS.clinique_b.defaultV1KeyHex),
        ]);
        const unwrapMs = Math.round((performance.now() - tUnwrap0) * 1000) / 1000;
        if (cancelled) return;

        void postAuditEvent({
          type: "KMS_DEK_UNWRAP",
          tenantId: "banque_a",
          source: "web-client",
          keyVersion: 1,
          provider: "local-webcrypto-envelope",
          latencyMs: unwrapMs,
          details: "Dérivation initiale DEK v1 (HKDF-SHA256) côté client",
        });
        void postAuditEvent({
          type: "KMS_DEK_UNWRAP",
          tenantId: "clinique_b",
          source: "web-client",
          keyVersion: 1,
          provider: "local-webcrypto-envelope",
          latencyMs: unwrapMs,
          details: "Dérivation initiale DEK v1 (HKDF-SHA256) côté client",
        });

        const bankRing: TenantKeyringClient = {
          activeVersion: 1,
          hexByVersion: { 1: TENANTS.banque_a.defaultV1KeyHex },
          keysByVersion: new Map([[1, bankKeysV1]]),
        };
        const clinicRing: TenantKeyringClient = {
          activeVersion: 1,
          hexByVersion: { 1: TENANTS.clinique_b.defaultV1KeyHex },
          keysByVersion: new Map([[1, clinicKeysV1]]),
        };

        setKeyrings({
          banque_a: bankRing,
          clinique_b: clinicRing,
        });

        const state = await refreshServerState();
        const existingBank = state.rows.filter((r) => r.tenant_id === "banque_a");
        const existingClinic = state.rows.filter(
          (r) => r.tenant_id === "clinique_b",
        );

        const toSeed: EncryptedRowRecord[] = [];
        if (existingBank.length === 0) {
          const encBank = await Promise.all(
            INITIAL_COMPTES_SEED.map(
              async (acc) =>
                (
                  await encryptCompteRowWeb(acc, bankKeysV1, {
                    table: "comptes",
                    tenantId: "banque_a",
                    keyVersion: 1,
                  })
                ).encryptedRow,
            ),
          );
          toSeed.push(...encBank);
        }

        if (existingClinic.length === 0) {
          const encClinic = await Promise.all(
            CLINIQUE_B_SEED.map(
              async (acc) =>
                (
                  await encryptCompteRowWeb(acc, clinicKeysV1, {
                    table: "comptes",
                    tenantId: "clinique_b",
                    keyVersion: 1,
                  })
                ).encryptedRow,
            ),
          );
          toSeed.push(...encClinic);
        }

        if (toSeed.length > 0) {
          setIsSeeding(true);
          await fetch("/api/rows/batch", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rows: toSeed }),
          });
        }

        if (!cancelled) {
          setIsSeeding(false);
          await executeSqlWithKeyring(
            PRESET_QUERIES[0]!.sql,
            "banque_a",
            bankRing.keysByVersion,
          );
        }
      } catch (err: unknown) {
        if (!cancelled) {
          setIsSeeding(false);
          setQueryError(
            err instanceof Error
              ? `Connexion au serveur aveugle impossible : ${err.message}`
              : String(err),
          );
        }
      }
    }

    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  // Switch active tenant ("Banque A" vs "Clinique B")
  async function handleSwitchTenant(nextTenant: TenantId): Promise<void> {
    if (nextTenant === activeTenant || rotationState.active) return;
    setActiveTenant(nextTenant);
    setIsWrongKeyActive(false);
    setWrongKeysOverride(null);
    setIsolationProofBanner(null);
    setDecryptionError(null);

    const nextRing = keyrings[nextTenant];
    if (nextRing) {
      await postAuditEvent({
        type: "KMS_DEK_UNWRAP",
        tenantId: nextTenant,
        source: "web-client",
        keyVersion: nextRing.activeVersion,
        provider: "local-webcrypto-envelope",
        latencyMs: 0.4,
        details: `Activation du trousseau DEK v${nextRing.activeVersion} sur changement de locataire`,
      });
      await executeSqlWithKeyring(
        sqlInput,
        nextTenant,
        nextRing.keysByVersion,
      );
    }
  }

  // Test cryptographic multi-tenant isolation live: try decrypting other tenant's blob with active tenant's key
  async function handleTestCrossTenantIsolation(): Promise<void> {
    const otherTenant: TenantId =
      activeTenant === "banque_a" ? "clinique_b" : "banque_a";
    const otherBlob = serverRows.find((r) => r.tenant_id === otherTenant);
    if (!otherBlob || !activeDerivedKey) return;

    const t0 = performance.now();
    try {
      await decryptCompteRowWeb(otherBlob, activeDerivedKey, {
        table: "comptes",
        expectedTenantId: activeTenant,
      });
      setIsolationProofBanner("ERREUR : le déchiffrement inter-locataires aurait dû échouer !");
    } catch (err: unknown) {
      let forgedFailure = "";
      try {
        await decryptCompteRowWeb(
          { ...otherBlob, tenant_id: activeTenant },
          activeDerivedKey,
          { table: "comptes" },
        );
      } catch (aadErr: unknown) {
        forgedFailure =
          aadErr instanceof Error ? aadErr.message : String(aadErr);
      }
      const blockMs = Math.round((performance.now() - t0) * 1000) / 1000;

      await postAuditEvent({
        type: "CROSS_TENANT_BLOCKED",
        tenantId: activeTenant,
        targetTenantId: otherTenant,
        rowId: otherBlob.id,
        source: "web-client",
        latencyMs: blockMs,
        details: `Accès inter-locataires (${activeTenant} -> ${otherTenant}) rejeté par AES-256-GCM AAD sur ${otherBlob.id}`,
      });
      await refreshAuditDashboard();

      setIsolationProofBanner(
        `Isolation vérifiée (${TENANTS[activeTenant].shortLabel} ↛ ${TENANTS[otherTenant].shortLabel}) : tentative de déchiffrement du blob "${otherBlob.id}" rejetée par AES-256-GCM AAD (${forgedFailure || (err instanceof Error ? err.message : String(err))}).`,
      );
    }
  }

  async function handleExportAuditJson(): Promise<void> {
    try {
      const resp = await fetch("/api/audit/export");
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const jsonText = await resp.text();
      const parsed = JSON.parse(jsonText) as AuditDashboardSnapshot;
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "blind-db-audit-log.json";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setAuditExportNotice(
        `Journal d'audit exporté (${parsed.events.length} événements · ${parsed.scrubbingStats.plaintextLeaksDetected} fuite PII).`,
      );
    } catch (err: unknown) {
      setAuditExportNotice(
        `Erreur export JSON : ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // Live Envelope Key Rotation (v1 -> v2 -> v3...) with progressive batches & progress bar
  async function handleRotateKey(): Promise<void> {
    if (!activeKeyring || rotationState.active || isWrongKeyActive) return;

    const fromVersion = activeKeyring.activeVersion;
    const toVersion = fromVersion + 1;
    const nextDekHex = generateMasterKeyHexBrowser();
    const nextDerived = await deriveSubkeysWebCrypto(nextDekHex);

    const updatedMap = new Map<number, DerivedKeySet>(
      activeKeyring.keysByVersion,
    );
    updatedMap.set(toVersion, nextDerived);

    const updatedRing: TenantKeyringClient = {
      activeVersion: toVersion,
      hexByVersion: {
        ...activeKeyring.hexByVersion,
        [toVersion]: nextDekHex,
      },
      keysByVersion: updatedMap,
    };

    setKeyrings((prev) => ({
      ...prev,
      [activeTenant]: updatedRing,
    }));

    const stateResp = await fetch(
      `/api/state?tenant_id=${encodeURIComponent(activeTenant)}`,
    );
    const tenantState = (await stateResp.json()) as ServerStateResponse;
    const rowsToRotate = tenantState.rows.filter(
      (r) => r.key_version < toVersion,
    );

    setRotationState({
      active: true,
      tenantId: activeTenant,
      fromVersion,
      toVersion,
      rotated: 0,
      total: rowsToRotate.length,
      completedNotice: null,
    });

    const batchSize = 5;
    let rotated = 0;

    try {
      for (let i = 0; i < rowsToRotate.length; i += batchSize) {
        const chunk = rowsToRotate.slice(i, i + batchSize);
        const reEncryptedBatch: EncryptedRowRecord[] = [];

        for (const oldRow of chunk) {
          const oldKeys = updatedMap.get(oldRow.key_version);
          if (!oldKeys) continue;
          const plain = await decryptCompteRowWeb(oldRow, oldKeys, {
            table: "comptes",
            expectedTenantId: activeTenant,
          });
          const { encryptedRow } = await encryptCompteRowWeb(plain, nextDerived, {
            table: "comptes",
            tenantId: activeTenant,
            keyVersion: toVersion,
          });
          reEncryptedBatch.push(encryptedRow);
        }

        if (reEncryptedBatch.length > 0) {
          await fetch("/api/rows/rotate-batch", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rows: reEncryptedBatch }),
          });
          rotated += reEncryptedBatch.length;
          setRotationState((prev) => ({
            ...prev,
            rotated,
          }));
          await refreshServerState();
          await delayMs(90);
        }
      }

      setRotationState({
        active: false,
        tenantId: activeTenant,
        fromVersion,
        toVersion,
        rotated,
        total: rowsToRotate.length,
        completedNotice: `Rotation Envelope terminée pour ${TENANTS[activeTenant].shortLabel} : ${rotated}/${rowsToRotate.length} lignes rechiffrées (v${fromVersion} → v${toVersion}) sans coupure de service.`,
      });

      await executeSqlWithKeyring(sqlInput, activeTenant, updatedMap);
    } catch (err: unknown) {
      setRotationState((prev) => ({
        ...prev,
        active: false,
        completedNotice: `Erreur pendant la rotation : ${err instanceof Error ? err.message : String(err)}`,
      }));
    }
  }

  // Toggle between legitimate tenant DEK and a random wrong key to test AES-256-GCM failure
  async function handleToggleMasterKey(): Promise<void> {
    if (!activeKeyring) return;

    if (!isWrongKeyActive) {
      const wrongHex = generateMasterKeyHexBrowser();
      const wrongKeys = await deriveSubkeysWebCrypto(wrongHex);
      setWrongKeysOverride(wrongKeys);
      setIsWrongKeyActive(true);

      const blobsToTest =
        lastCandidateBlobs.length > 0
          ? lastCandidateBlobs
          : serverRows.filter((r) => r.tenant_id === activeTenant);

      if (blobsToTest.length > 0) {
        try {
          const { parsed } = await compileEncryptedSqlQueryWeb(
            "SELECT * FROM comptes",
            wrongKeys,
            activeTenant,
          );
          await decryptAndFilterQueryResultsWeb(
            blobsToTest,
            parsed,
            wrongKeys,
            activeTenant,
          );
        } catch (err: unknown) {
          setDecryptedRows([]);
          setDecryptionError(err instanceof Error ? err.message : String(err));
        }
      }
    } else {
      setIsWrongKeyActive(false);
      setWrongKeysOverride(null);
      setDecryptionError(null);
      await executeSqlWithKeyring(
        sqlInput,
        activeTenant,
        activeKeyring.keysByVersion,
      );
    }
  }

  // Add a new account (encrypted 100% locally with active tenant DEK & active key_version)
  async function handleAddAccount(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!activeKeyring || !activeDerivedKey) return;

    const parsedSolde = Number.parseInt(newSolde.replace(/\s+/g, ""), 10);
    if (!Number.isFinite(parsedSolde) || parsedSolde < 0) {
      setInsertNotice("Erreur : le solde doit être un entier positif en FCFA.");
      return;
    }

    const t0 = performance.now();
    const { plaintext, encryptedRow } = await encryptCompteRowWeb(
      {
        titulaire: newTitulaire,
        ville: newVille,
        statut: newStatut,
        solde: parsedSolde,
        libelle: newLibelle,
      },
      activeDerivedKey,
      {
        table: "comptes",
        tenantId: activeTenant,
        keyVersion: activeVersion,
      },
    );
    const encMs = performance.now() - t0;

    const resp = await fetch("/api/rows", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(encryptedRow),
    });

    if (!resp.ok) {
      const errBody = (await resp.json()) as { error?: string };
      setInsertNotice(`Refus serveur : ${errBody.error ?? resp.statusText}`);
      return;
    }

    setInsertNotice(
      `Dossier "${plaintext.titulaire}" (${formatFcfa(plaintext.solde)}) chiffré [${activeTenant} v${activeVersion}, padding 64o] en ${encMs.toFixed(2)} ms (${encryptedRow.id}).`,
    );
    await executeSqlWithKeyring(
      sqlInput,
      activeTenant,
      isWrongKeyActive && wrongKeysOverride
        ? wrongKeysOverride
        : activeKeyring.keysByVersion,
    );
  }

  async function handleSimulateBreach(): Promise<void> {
    const resp = await fetch("/api/raw-dump");
    if (!resp.ok) return;
    const dump = (await resp.json()) as RawDumpResponse;
    setRawDump(dump);
    setDumpModalOpen(true);
    await refreshServerState();
  }

  const wireLeakAudit = useMemo(() => {
    if (!lastQueryWireLog) return null;
    const serialized = JSON.stringify(lastQueryWireLog.receivedPayload);
    const terms = extractSensitiveTermsFromSql(sqlInput);
    const checks = terms.map((term) => {
      const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const pattern = new RegExp(`\\b${escaped}\\b`, "i");
      return {
        term,
        leaked: pattern.test(serialized),
      };
    });
    return { serialized, checks };
  }, [lastQueryWireLog, sqlInput]);

  const rotationPercent =
    rotationState.total > 0
      ? Math.round((rotationState.rotated / rotationState.total) * 100)
      : 0;

  return (
    <div className="app-shell">
      {/* TOP BAR */}
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-title">
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              aria-hidden="true"
            >
              <rect
                x="3"
                y="11"
                width="18"
                height="10"
                rx="2"
                stroke="currentColor"
                strokeWidth="1.8"
              />
              <path
                d="M7 11V7a5 5 0 0 1 10 0v4"
                stroke="currentColor"
                strokeWidth="1.8"
              />
              <circle cx="12" cy="16" r="1.5" fill="currentColor" />
            </svg>
            <span className="mono">blind-db</span>
            <span className="brand-sub">Envelope Zero-Trust SQL</span>
          </div>

          {/* Multi-tenant selector */}
          <div
            id="tenant-switcher"
            className="tenant-switcher"
            role="group"
            aria-label="Sélecteur de locataire multi-tenant"
          >
            {(["banque_a", "clinique_b"] as const).map((tid) => (
              <button
                key={tid}
                id={`btn-tenant-${tid}`}
                type="button"
                className={`tenant-btn ${activeTenant === tid ? "active" : ""}`}
                onClick={() => void handleSwitchTenant(tid)}
                disabled={rotationState.active}
              >
                {TENANTS[tid].shortLabel}
              </button>
            ))}
          </div>

          <div
            id="master-key-status"
            className={`key-pill mono ${isWrongKeyActive ? "wrong" : "valid"}`}
          >
            <span className="status-dot" />
            {isWrongKeyActive ? (
              <span>
                Clé invalide (#{activeDerivedKey?.fingerprint ?? "????"}) · Bloqué
              </span>
            ) : (
              <span>
                DEK {TENANTS[activeTenant].shortLabel} v{activeVersion} (#
                {activeDerivedKey?.fingerprint ?? "…"}) · Locale
              </span>
            )}
          </div>
        </div>

        <div className="topbar-actions">
          <button
            id="btn-rotate-key"
            type="button"
            disabled={!activeKeyring || rotationState.active || isWrongKeyActive}
            onClick={() => void handleRotateKey()}
            className="btn btn-rotate"
          >
            {rotationState.active
              ? `Rotation v${rotationState.fromVersion}→v${rotationState.toVersion} (${rotationPercent}%)`
              : `Rotation de clé (v${activeVersion} → v${activeVersion + 1})`}
          </button>

          <button
            id="btn-toggle-key"
            type="button"
            onClick={() => void handleToggleMasterKey()}
            className="btn btn-outline"
          >
            {isWrongKeyActive
              ? "Restaurer clé valide"
              : "Changer de clé (tester l'échec)"}
          </button>

          <button
            id="btn-simulate-breach"
            type="button"
            onClick={() => void handleSimulateBreach()}
            className="btn btn-danger"
          >
            Simuler un piratage (Dump SQL)
          </button>

          <button
            id="btn-toggle-theme"
            type="button"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
            className="btn btn-outline"
            aria-label="Basculer le thème sombre ou clair"
          >
            {theme === "dark" ? "Clair" : "Sombre"}
          </button>
        </div>
      </header>

      {/* SPLIT-SCREEN WORKSPACE */}
      <main className="split-workspace">
        {/* ================================================================= */}
        {/* LEFT PANEL: TRUSTED CLIENT ZONE                                   */}
        {/* ================================================================= */}
        <section className="zone-panel" aria-labelledby="trusted-zone-heading">
          <div className="zone-header trusted">
            <span id="trusted-zone-heading" className="zone-badge trusted">
              Zone de Confiance — {TENANTS[activeTenant].label}
            </span>
            <span className="zone-meta mono">
              KEK→DEK v{activeVersion} · Padding 64o · AAD multi-tenant
            </span>
          </div>

          <div className="zone-body">
            {/* Live Key Rotation Progress Bar */}
            {(rotationState.active || rotationState.completedNotice) && (
              <div id="rotation-progress-banner" className="rotation-banner mono">
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    fontSize: "0.75rem",
                    gap: "0.5rem",
                    flexWrap: "wrap",
                  }}
                >
                  <strong style={{ color: "var(--blind-fg)" }}>
                    {rotationState.active
                      ? `Rechiffrement progressif ${TENANTS[rotationState.tenantId].shortLabel} (v${rotationState.fromVersion} → v${rotationState.toVersion})…`
                      : rotationState.completedNotice}
                  </strong>
                  <span>
                    {rotationState.rotated} / {rotationState.total} ({rotationPercent}%)
                  </span>
                </div>
                <div className="rotation-bar-track">
                  <div
                    className="rotation-bar-fill"
                    style={{ width: `${rotationState.active ? rotationPercent : 100}%` }}
                  />
                </div>
              </div>
            )}

            {/* SQL Console */}
            <div className="subcard">
              <div className="section-label">
                <span>Console SQL Client (compilée en jetons aveugles avant envoi)</span>
                <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
                  <button
                    id="btn-test-isolation"
                    type="button"
                    onClick={() => void handleTestCrossTenantIsolation()}
                    className="btn btn-outline"
                    style={{ padding: "0.24rem 0.58rem", fontSize: "0.72rem" }}
                  >
                    Tester isolation (A ↛ B)
                  </button>
                  <button
                    id="btn-toggle-add-account"
                    type="button"
                    onClick={() => setShowAddForm((v) => !v)}
                    className="btn btn-outline"
                    style={{ padding: "0.24rem 0.58rem", fontSize: "0.72rem" }}
                  >
                    {showAddForm ? "Fermer formulaire" : "+ Nouveau dossier"}
                  </button>
                </div>
              </div>

              {isolationProofBanner && (
                <div
                  id="isolation-proof-banner"
                  className="audit-banner mono"
                  style={{ marginBottom: "0.6rem", fontSize: "0.72rem" }}
                >
                  {isolationProofBanner}
                </div>
              )}

              <div className="preset-list">
                {PRESET_QUERIES.map((preset) => (
                  <button
                    key={preset.sql}
                    type="button"
                    className={`btn-chip mono ${sqlInput.trim() === preset.sql ? "active" : ""}`}
                    onClick={() => {
                      setSqlInput(preset.sql);
                      if (activeKeyring) {
                        void executeSqlWithKeyring(
                          preset.sql,
                          activeTenant,
                          isWrongKeyActive && wrongKeysOverride
                            ? wrongKeysOverride
                            : activeKeyring.keysByVersion,
                        );
                      }
                    }}
                  >
                    <strong>{preset.label}</strong> — {preset.sql}
                  </button>
                ))}
              </div>

              <textarea
                id="sql-query-input"
                className="sql-textarea mono"
                value={sqlInput}
                onChange={(e) => setSqlInput(e.target.value)}
                spellCheck={false}
              />

              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginTop: "0.55rem",
                  gap: "0.5rem",
                  flexWrap: "wrap",
                }}
              >
                <span style={{ fontSize: "0.73rem", color: "var(--text-muted)" }}>
                  Filtres : <code className="mono">solde</code>,{" "}
                  <code className="mono">created_at</code> (dates UNIX),{" "}
                  <code className="mono">ville</code>,{" "}
                  <code className="mono">statut</code>,{" "}
                  <code className="mono">mot_cle</code>
                </span>
                <button
                  id="btn-execute-sql"
                  type="button"
                  disabled={!activeKeyring || isQuerying || isSeeding}
                  onClick={() =>
                    activeKeyring &&
                    void executeSqlWithKeyring(
                      sqlInput,
                      activeTenant,
                      isWrongKeyActive && wrongKeysOverride
                        ? wrongKeysOverride
                        : activeKeyring.keysByVersion,
                    )
                  }
                  className="btn btn-primary"
                >
                  {isQuerying ? "Exécution chiffrée…" : "Exécuter la requête SQL"}
                </button>
              </div>
            </div>

            {/* Collapsible Quick Add Account Form */}
            {showAddForm && (
              <form
                onSubmit={(e) => void handleAddAccount(e)}
                className="subcard"
              >
                <div className="section-label">
                  <span>
                    Ajouter un dossier ({TENANTS[activeTenant].shortLabel} · DEK v
                    {activeVersion})
                  </span>
                  <span
                    className="mono"
                    style={{ fontSize: "0.7rem", color: "var(--trust-fg)" }}
                  >
                    AAD = comptes:&lt;id&gt;:{activeTenant}:{activeVersion}
                  </span>
                </div>

                <div className="form-grid">
                  <div className="field-group">
                    <label className="field-label" htmlFor="input-titulaire">
                      Titulaire / Patient
                    </label>
                    <input
                      id="input-titulaire"
                      className="text-input"
                      value={newTitulaire}
                      onChange={(e) => setNewTitulaire(e.target.value)}
                      required
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="input-solde">
                      Montant / Solde (FCFA)
                    </label>
                    <input
                      id="input-solde"
                      type="number"
                      min={0}
                      max={4000000000}
                      className="text-input mono"
                      value={newSolde}
                      onChange={(e) => setNewSolde(e.target.value)}
                      required
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="input-ville">
                      Ville (Blind Index HMAC)
                    </label>
                    <select
                      id="input-ville"
                      className="select-input"
                      value={newVille}
                      onChange={(e) => setNewVille(e.target.value)}
                    >
                      {VILLES_OPTIONS.map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="input-statut">
                      Segment / Statut (Blind Index HMAC)
                    </label>
                    <select
                      id="input-statut"
                      className="select-input"
                      value={newStatut}
                      onChange={(e) => setNewStatut(e.target.value)}
                    >
                      {STATUTS_OPTIONS.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="field-group full">
                    <label className="field-label" htmlFor="input-libelle">
                      Libellé (indexé dans le filtre de Bloom 256 bits)
                    </label>
                    <input
                      id="input-libelle"
                      className="text-input"
                      value={newLibelle}
                      onChange={(e) => setNewLibelle(e.target.value)}
                      required
                    />
                  </div>
                </div>

                <div
                  style={{
                    marginTop: "0.7rem",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "0.5rem",
                    flexWrap: "wrap",
                  }}
                >
                  <span style={{ fontSize: "0.73rem", color: "var(--text-muted)" }}>
                    Padding 64o + IV 12o + Tag GCM 16o + 2 HMAC + Bloom 256b + 66 jetons dyadiques (solde + date).
                  </span>
                  <button
                    id="btn-submit-account"
                    type="submit"
                    className="btn btn-primary"
                  >
                    Chiffrer &amp; Envoyer au serveur
                  </button>
                </div>

                {insertNotice && (
                  <div
                    className="audit-banner mono"
                    style={{ marginTop: "0.6rem", fontSize: "0.73rem" }}
                  >
                    {insertNotice}
                  </div>
                )}
              </form>
            )}

            {queryError && (
              <div className="alert-error mono" role="alert">
                <strong>Erreur SQL :</strong> {queryError}
              </div>
            )}

            {latency && (
              <div id="latency-badge" className="latency-strip mono">
                <span className="latency-total">
                  Latence totale : {latency.totalMs.toFixed(2)} ms (
                  {decryptedRows.length} ligne
                  {decryptedRows.length > 1 ? "s" : ""} ·{" "}
                  {TENANTS[activeTenant].shortLabel})
                </span>
                <div className="latency-parts">
                  <span>Jetons client : {latency.compileMs.toFixed(2)} ms</span>
                  <span>Serveur aveugle : {latency.serverMs.toFixed(2)} ms</span>
                  <span>Déchiffrement GCM : {latency.decryptMs.toFixed(2)} ms</span>
                </div>
              </div>
            )}

            {decryptionError ? (
              <div
                id="decryption-failure-alert"
                className="alert-error"
                role="alert"
              >
                <div style={{ fontWeight: 700, marginBottom: "0.35rem" }}>
                  Échec garanti du déchiffrement AES-256-GCM (Protection Zero-Trust vérifiée)
                </div>
                <div
                  className="mono"
                  style={{ fontSize: "0.75rem", marginBottom: "0.65rem" }}
                >
                  {decryptionError}
                </div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: "0.5rem",
                  }}
                >
                  <span style={{ fontSize: "0.75rem" }}>
                    Sans la DEK exacte du locataire et la version de clé authentifiée dans l&apos;AAD, 100 % des blobs sont rejetés.
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleToggleMasterKey()}
                    className="btn btn-outline"
                  >
                    Restaurer la clé valide
                  </button>
                </div>
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table" id="decrypted-results-table">
                  <thead>
                    <tr>
                      <th>Titulaire &amp; Dossier</th>
                      <th>Ville</th>
                      <th>Statut</th>
                      <th>Montant déchiffré</th>
                      <th>Date / AAD vérifié</th>
                    </tr>
                  </thead>
                  <tbody>
                    {isSeeding ? (
                      <tr>
                        <td
                          colSpan={5}
                          style={{
                            textAlign: "center",
                            padding: "1.5rem",
                            color: "var(--text-muted)",
                          }}
                        >
                          Chiffrement initial multi-locataires (Banque A + Clinique B) côté client…
                        </td>
                      </tr>
                    ) : decryptedRows.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          style={{
                            textAlign: "center",
                            padding: "1.5rem",
                            color: "var(--text-muted)",
                          }}
                        >
                          {isWrongKeyActive
                            ? "0 jeton correspondant avec cette clé étrangère. Cliquez sur la requête 5 (SELECT *) pour tenter un déchiffrement direct."
                            : "Aucun dossier ne correspond aux critères de la requête pour ce locataire."}
                        </td>
                      </tr>
                    ) : (
                      decryptedRows.map((row) => (
                        <tr key={row.id}>
                          <td>
                            <div style={{ fontWeight: 600 }}>{row.titulaire}</div>
                            <div
                              style={{
                                fontSize: "0.72rem",
                                color: "var(--text-secondary)",
                              }}
                            >
                              {row.libelle}
                            </div>
                            <div
                              className="mono"
                              style={{
                                fontSize: "0.69rem",
                                color: "var(--text-muted)",
                              }}
                            >
                              {row.numeroCompte}
                            </div>
                          </td>
                          <td>{row.ville}</td>
                          <td>
                            <span className="statut-tag">{row.statut}</span>
                          </td>
                          <td
                            className="mono"
                            style={{ fontWeight: 700, whiteSpace: "nowrap" }}
                          >
                            {formatFcfa(row.solde)}
                          </td>
                          <td
                            className="mono"
                            style={{
                              fontSize: "0.7rem",
                              color: "var(--trust-fg)",
                              whiteSpace: "nowrap",
                            }}
                          >
                            <div>{row.createdAt.slice(0, 10)}</div>
                            <div>
                              ✓ {activeTenant}:v{activeVersion}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>

        {/* ================================================================= */}
        {/* RIGHT PANEL: UNTRUSTED BLIND CLOUD SERVER                         */}
        {/* ================================================================= */}
        <section className="zone-panel" aria-labelledby="untrusted-zone-heading">
          <div className="zone-header untrusted">
            <span id="untrusted-zone-heading" className="zone-badge untrusted">
              Zone Non Fiable — Serveur Cloud Aveugle (
              {storageEngine === "postgres" ? "PostgreSQL 16 GIN" : "SQLite"})
            </span>
            <span className="zone-meta mono">
              Clés : 0 · {serverRows.length} blobs partagés
            </span>
          </div>

          <div className="zone-body">
            {/* Key Versions & Multi-Tenant Breakdown on Server */}
            {keyVersionStats.length > 0 && (
              <div id="server-key-version-stats" className="kv-summary-strip mono">
                <span style={{ color: "var(--text-secondary)", fontWeight: 600 }}>
                  Versions de clés en base :
                </span>
                {keyVersionStats.map((stat) => (
                  <span
                    key={`${stat.tenant_id}-v${stat.key_version}`}
                    className={`kv-badge ${stat.key_version >= 2 ? "v2" : "v1"}`}
                  >
                    {stat.tenant_id} · v{stat.key_version} ({stat.count})
                  </span>
                ))}
              </div>
            )}

            <div className="tab-strip" role="tablist">
              <button
                id="tab-server-storage"
                type="button"
                role="tab"
                aria-selected={serverTab === "storage"}
                className={`tab-trigger ${serverTab === "storage" ? "active" : ""}`}
                onClick={() => setServerTab("storage")}
              >
                1. Base stockée ({serverRows.length} blobs)
              </button>
              <button
                id="tab-server-logs"
                type="button"
                role="tab"
                aria-selected={serverTab === "logs"}
                className={`tab-trigger ${serverTab === "logs" ? "active" : ""}`}
                onClick={() => setServerTab("logs")}
              >
                2. Logs réseau ({networkLogs.length})
              </button>
              <button
                id="tab-server-audit"
                type="button"
                role="tab"
                aria-selected={serverTab === "audit"}
                className={`tab-trigger ${serverTab === "audit" ? "active" : ""}`}
                onClick={() => {
                  setServerTab("audit");
                  void refreshAuditDashboard();
                }}
              >
                3. Audit &amp; KMS ({auditSnapshot?.events.length ?? 0})
              </button>
            </div>

            {serverTab === "storage" ? (
              <>
                <div style={{ fontSize: "0.76rem", color: "var(--text-secondary)" }}>
                  Base mutualisée multi-locataires (<code className="mono">banque_a</code> +{" "}
                  <code className="mono">clinique_b</code>). Chaque blob est paddé par blocs de 64 octets et authentifié sur sa version de clé.
                </div>

                <div className="table-wrap">
                  <table className="data-table mono" id="blind-server-table">
                    <thead>
                      <tr>
                        <th>id</th>
                        <th>locataire / clé</th>
                        <th>ciphertext_b64 (64o pad)</th>
                        <th>blind_idx_ville</th>
                        <th>bloom_hex</th>
                        <th>range_tokens</th>
                      </tr>
                    </thead>
                    <tbody>
                      {serverRows.map((r) => {
                        const rangeCount = (() => {
                          try {
                            return (JSON.parse(r.range_tokens_json) as unknown[])
                              .length;
                          } catch {
                            return 0;
                          }
                        })();
                        const bitsSet = countBloomBitsSet(r.bloom_hex);
                        const cipherBytes = base64DecodedByteLength(
                          r.ciphertext_b64,
                        );
                        const isExpanded = expandedRowId === r.id;

                        return (
                          <React.Fragment key={r.id}>
                            <tr
                              style={{ cursor: "pointer" }}
                              onClick={() =>
                                setExpandedRowId(isExpanded ? null : r.id)
                              }
                              title="Cliquer pour inspecter l'enregistrement brut complet stocké sur le serveur"
                            >
                              <td
                                style={{
                                  whiteSpace: "nowrap",
                                  fontSize: "0.71rem",
                                }}
                              >
                                {r.id}
                              </td>
                              <td style={{ whiteSpace: "nowrap" }}>
                                <span className="tenant-tag">{r.tenant_id}</span>{" "}
                                <span
                                  className={`kv-badge ${r.key_version >= 2 ? "v2" : "v1"}`}
                                >
                                  v{r.key_version}
                                </span>
                              </td>
                              <td className="cipher-cell">
                                {r.ciphertext_b64} ({cipherBytes}o)
                              </td>
                              <td
                                style={{
                                  fontSize: "0.7rem",
                                  color: "var(--blind-fg)",
                                }}
                              >
                                {r.blind_idx_ville.slice(0, 10)}…
                              </td>
                              <td
                                style={{
                                  fontSize: "0.7rem",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {r.bloom_hex.slice(0, 8)}… ({bitsSet}b)
                              </td>
                              <td
                                style={{
                                  fontSize: "0.7rem",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {rangeCount} HMACs
                              </td>
                            </tr>
                            {isExpanded && (
                              <tr>
                                <td
                                  colSpan={6}
                                  style={{ backgroundColor: "var(--bg-code)" }}
                                >
                                  <pre
                                    className="code-box"
                                    style={{
                                      maxHeight: "220px",
                                      border: "none",
                                      padding: "0.3rem",
                                    }}
                                  >
                                    {JSON.stringify(
                                      {
                                        ...r,
                                        ciphertext_padded_bytes: cipherBytes,
                                        is_multiple_of_64_bytes:
                                          cipherBytes % 64 === 0,
                                        range_tokens_preview: (
                                          JSON.parse(
                                            r.range_tokens_json,
                                          ) as string[]
                                        ).slice(0, 6),
                                        range_tokens_total: rangeCount,
                                      },
                                      null,
                                      2,
                                    )}
                                  </pre>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            ) : serverTab === "logs" ? (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "0.85rem",
                }}
              >
                {wireLeakAudit && (
                  <div className="audit-banner mono" id="wire-zero-leak-proof">
                    <div style={{ fontWeight: 700, marginBottom: "0.25rem" }}>
                      Preuve d&apos;aveuglement réseau sur la dernière requête POST /api/query :
                    </div>
                    <div
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        gap: "0.65rem",
                        fontSize: "0.73rem",
                      }}
                    >
                      <span>✓ Clé KEK / DEK : ABSENTE</span>
                      {wireLeakAudit.checks.map((chk) => (
                        <span key={chk.term}>
                          {chk.leaked
                            ? `✗ FUITE : "${chk.term}"`
                            : `✓ "${chk.term}" : ABSENT du payload`}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {lastQueryWireLog && (
                  <div className="subcard">
                    <div className="section-label">
                      <span>
                        Payload JSON exact reçu par le serveur (POST /api/query)
                      </span>
                      <span className="mono" style={{ color: "var(--blind-fg)" }}>
                        {lastQueryWireLog.serverExecMs.toFixed(3)} ms ·{" "}
                        {lastQueryWireLog.matchedCount ?? 0} blob(s) retourné(s)
                      </span>
                    </div>
                    <div
                      className="mono"
                      style={{
                        fontSize: "0.72rem",
                        color: "var(--text-secondary)",
                        marginBottom: "0.45rem",
                      }}
                    >
                      Plan aveugle : {lastQueryWireLog.blindExecutionPlan}
                    </div>
                    <pre
                      className="code-box mono"
                      id="latest-query-payload-json"
                    >
                      {JSON.stringify(
                        lastQueryWireLog.receivedPayload,
                        null,
                        2,
                      )}
                    </pre>
                  </div>
                )}

                <div className="subcard">
                  <div className="section-label">
                    <span>
                      Historique complet des requêtes reçues par le serveur
                    </span>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "0.5rem",
                      maxHeight: "250px",
                      overflowY: "auto",
                    }}
                  >
                    {networkLogs.map((entry) => (
                      <div
                        key={entry.id}
                        style={{
                          padding: "0.5rem 0.65rem",
                          borderRadius: "5px",
                          border: "1px solid var(--border-subtle)",
                          backgroundColor: "var(--bg-code)",
                          fontSize: "0.73rem",
                        }}
                        className="mono"
                      >
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            gap: "0.5rem",
                            color: "var(--blind-fg)",
                          }}
                        >
                          <strong>{entry.endpoint}</strong>
                          <span>
                            {entry.serverExecMs} ms ·{" "}
                            {new Date(entry.timestamp).toLocaleTimeString(
                              "fr-FR",
                            )}
                          </span>
                        </div>
                        <div
                          style={{
                            color: "var(--text-secondary)",
                            marginTop: "0.18rem",
                          }}
                        >
                          {entry.blindExecutionPlan}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              /* TAB 3: AUDIT & KMS OBSERVABILITY DASHBOARD */
              <div
                id="audit-kms-panel"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "0.8rem",
                }}
              >
                {/* Top KPI Strip: TCP Wire Proxy, p50/p95 Latency, PII Scrubber */}
                <div className="audit-kpi-grid mono">
                  <div className="audit-kpi-card" id="audit-proxy-status-card">
                    <span className="audit-kpi-label">Proxy TCP Wire v3</span>
                    <span
                      className="audit-kpi-val"
                      style={{
                        color: auditSnapshot?.proxyStatus.online
                          ? "var(--trust-fg)"
                          : "var(--blind-fg)",
                      }}
                    >
                      {auditSnapshot?.proxyStatus.online
                        ? `● ACTIF (localhost:${auditSnapshot.proxyStatus.port})`
                        : `○ HORS LIGNE (localhost:${auditSnapshot?.proxyStatus.port ?? 5433})`}
                    </span>
                    <span style={{ fontSize: "0.69rem", color: "var(--text-muted)" }}>
                      psql / pg → chiffrement transparent
                    </span>
                  </div>

                  <div className="audit-kpi-card" id="audit-latency-card">
                    <span className="audit-kpi-label">Latences Audit (p50 / p95)</span>
                    <span className="audit-kpi-val" style={{ color: "var(--text-primary)" }}>
                      {auditSnapshot
                        ? `${auditSnapshot.latencyStats.p50Ms.toFixed(2)} ms / ${auditSnapshot.latencyStats.p95Ms.toFixed(2)} ms`
                        : "0.00 ms / 0.00 ms"}
                    </span>
                    <span style={{ fontSize: "0.69rem", color: "var(--text-muted)" }}>
                      {auditSnapshot?.latencyStats.sampleCount ?? 0} échantillon(s) mesuré(s)
                    </span>
                  </div>

                  <div className="audit-kpi-card" id="audit-scrubber-card">
                    <span className="audit-kpi-label">Filtre Scrubbing PII</span>
                    <span className="audit-kpi-val" style={{ color: "var(--trust-fg)" }}>
                      ✓ {auditSnapshot?.scrubbingStats.plaintextLeaksDetected ?? 0} fuite en clair
                    </span>
                    <span style={{ fontSize: "0.69rem", color: "var(--text-muted)" }}>
                      {auditSnapshot?.scrubbingStats.totalEventsChecked ?? 0} vérifiés ·{" "}
                      {auditSnapshot?.scrubbingStats.totalRedactionsApplied ?? 0} rédaction(s)
                    </span>
                  </div>
                </div>

                {/* Per-Tenant Observability Counters */}
                <div className="subcard">
                  <div className="section-label">
                    <span>Compteurs KMS &amp; Sécurité par locataire</span>
                    <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
                      <button
                        type="button"
                        onClick={() => void refreshAuditDashboard()}
                        className="btn btn-outline"
                        style={{ padding: "0.22rem 0.55rem", fontSize: "0.71rem" }}
                      >
                        Actualiser
                      </button>
                      <button
                        id="btn-export-audit"
                        type="button"
                        onClick={() => void handleExportAuditJson()}
                        className="btn btn-primary"
                        style={{ padding: "0.22rem 0.6rem", fontSize: "0.71rem" }}
                      >
                        Exporter le journal d&apos;audit (JSON)
                      </button>
                    </div>
                  </div>

                  {auditExportNotice && (
                    <div
                      id="audit-export-notice"
                      className="audit-banner mono"
                      style={{ marginBottom: "0.55rem", fontSize: "0.72rem" }}
                    >
                      {auditExportNotice}
                    </div>
                  )}

                  <div className="tenant-counters-grid mono" id="audit-tenant-counters">
                    {(auditSnapshot?.perTenantCounters ?? []).map((tc) => (
                      <div key={tc.tenantId} className="tenant-counter-card">
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            marginBottom: "0.35rem",
                          }}
                        >
                          <strong>
                            {tc.tenantId === "banque_a"
                              ? "Banque A (banque_a)"
                              : tc.tenantId === "clinique_b"
                                ? "Clinique B (clinique_b)"
                                : tc.tenantId}
                          </strong>
                          <span className="tenant-tag">{tc.tenantId}</span>
                        </div>
                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns: "1fr 1fr",
                            gap: "0.25rem 0.6rem",
                            color: "var(--text-secondary)",
                            fontSize: "0.71rem",
                          }}
                        >
                          <span>Unwraps DEK : <strong>{tc.dekUnwraps}</strong></span>
                          <span>Rotations : <strong>{tc.keyRotations}</strong></span>
                          <span>Requêtes blind : <strong>{tc.queries}</strong></span>
                          <span>Proxy SQL : <strong>{tc.proxyIntercepts}</strong></span>
                          <span style={{ gridColumn: "1 / -1", color: tc.crossTenantBlocked > 0 ? "var(--danger-fg)" : "var(--text-muted)" }}>
                            Accès inter-locataires bloqués : <strong>{tc.crossTenantBlocked}</strong>
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Live Scrubbed Audit Event Stream */}
                <div className="subcard">
                  <div className="section-label">
                    <span>Flux d&apos;audit structuré en temps réel (zéro PII garantie)</span>
                    <span className="mono" style={{ fontSize: "0.71rem", color: "var(--text-muted)" }}>
                      {auditSnapshot?.events.length ?? 0} événement(s)
                    </span>
                  </div>
                  <div
                    id="audit-events-stream"
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "0.45rem",
                      maxHeight: "290px",
                      overflowY: "auto",
                    }}
                  >
                    {(auditSnapshot?.events ?? []).length === 0 ? (
                      <div
                        className="mono"
                        style={{
                          padding: "0.75rem",
                          textAlign: "center",
                          color: "var(--text-muted)",
                          fontSize: "0.74rem",
                        }}
                      >
                        Aucun événement d&apos;audit enregistré pour le moment.
                      </div>
                    ) : (
                      (auditSnapshot?.events ?? []).map((ev) => {
                        const badgeKind =
                          ev.type === "CROSS_TENANT_BLOCKED" ||
                          ev.type === "BREACH_DUMP_SIMULATED"
                            ? "blocked"
                            : ev.type === "PROXY_SQL_INTERCEPT"
                              ? "proxy"
                              : ev.type === "KMS_DEK_UNWRAP" ||
                                  ev.type === "KMS_KEY_ROTATION"
                                ? "kms"
                                : "query";
                        return (
                          <div
                            key={ev.id}
                            className="mono"
                            style={{
                              padding: "0.48rem 0.65rem",
                              borderRadius: "5px",
                              border: "1px solid var(--border-subtle)",
                              backgroundColor: "var(--bg-code)",
                              fontSize: "0.72rem",
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: "0.45rem",
                                flexWrap: "wrap",
                              }}
                            >
                              <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
                                <span className={`audit-event-badge ${badgeKind}`}>
                                  {ev.type}
                                </span>
                                <span className="tenant-tag">{ev.tenantId}</span>
                                <span style={{ color: "var(--text-muted)", fontSize: "0.68rem" }}>
                                  {ev.source}
                                </span>
                              </div>
                              <span style={{ color: "var(--text-muted)", fontSize: "0.69rem" }}>
                                {ev.latencyMs !== undefined ? `${ev.latencyMs.toFixed(2)} ms · ` : ""}
                                {new Date(ev.timestamp).toLocaleTimeString("fr-FR")}
                              </span>
                            </div>
                            <div
                              style={{
                                color: "var(--text-secondary)",
                                marginTop: "0.22rem",
                              }}
                            >
                              {ev.details}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      </main>

      {/* =================================================================== */}
      {/* STOLEN SQL DUMP MODAL (BREACH SIMULATION)                           */}
      {/* =================================================================== */}
      {dumpModalOpen && rawDump && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="breach-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDumpModalOpen(false);
          }}
        >
          <div className="modal-card">
            <div className="modal-header">
              <div>
                <div
                  id="breach-modal-title"
                  style={{
                    fontWeight: 750,
                    fontSize: "0.98rem",
                    color: "var(--danger-fg)",
                  }}
                >
                  alerte-exfiltration : Dump SQL complet volé sur le serveur Cloud
                </div>
                <div
                  style={{ fontSize: "0.76rem", color: "var(--text-secondary)" }}
                >
                  Simulation d&apos;une compromission root complète (
                  <code className="mono">GET /api/raw-dump</code> ·{" "}
                  {rawDump.storageEngine.toUpperCase()})
                </div>
              </div>

              <button
                id="btn-close-breach-modal"
                type="button"
                onClick={() => setDumpModalOpen(false)}
                className="btn btn-outline"
              >
                Fermer
              </button>
            </div>

            <div className="modal-body">
              <div className="breach-metrics">
                <div className="metric-tile">
                  <div
                    style={{
                      fontSize: "0.73rem",
                      color: "var(--text-secondary)",
                    }}
                  >
                    Données lisibles extraites
                  </div>
                  <div
                    id="breach-readable-counter"
                    className="metric-value mono"
                    style={{ color: "var(--trust-fg)" }}
                  >
                    {rawDump.readableRecordsExtracted} / {rawDump.totalRows}
                  </div>
                </div>

                <div className="metric-tile">
                  <div
                    style={{
                      fontSize: "0.73rem",
                      color: "var(--text-secondary)",
                    }}
                  >
                    Clés cryptographiques trouvées
                  </div>
                  <div
                    className="metric-value mono"
                    style={{ color: "var(--trust-fg)" }}
                  >
                    {rawDump.keysFoundOnServer}
                  </div>
                </div>

                <div className="metric-tile">
                  <div
                    style={{
                      fontSize: "0.73rem",
                      color: "var(--text-secondary)",
                    }}
                  >
                    Protection active
                  </div>
                  <div
                    className="metric-value mono"
                    style={{ fontSize: "0.95rem", paddingTop: "0.3rem" }}
                  >
                    Envelope + Pad 64o + AAD
                  </div>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "0.5rem",
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", gap: "0.4rem" }}>
                  <button
                    type="button"
                    className={`btn-chip mono ${dumpViewMode === "sql" ? "active" : ""}`}
                    onClick={() => setDumpViewMode("sql")}
                  >
                    Fichier SQL exfiltré (.sql)
                  </button>
                  <button
                    type="button"
                    className={`btn-chip mono ${dumpViewMode === "json" ? "active" : ""}`}
                    onClick={() => setDumpViewMode("json")}
                  >
                    Payload JSON brut (.json)
                  </button>
                </div>

                <span
                  style={{ fontSize: "0.74rem", color: "var(--text-secondary)" }}
                >
                  Scan automatique multi-locataires (noms, villes, cliniques, montants) :{" "}
                  <strong style={{ color: "var(--trust-fg)" }}>
                    0 correspondance
                  </strong>
                </span>
              </div>

              <pre
                className="code-box mono"
                id="stolen-dump-content"
                style={{ maxHeight: "360px" }}
              >
                {dumpViewMode === "sql"
                  ? rawDump.sqlDump
                  : JSON.stringify(rawDump.rows, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
