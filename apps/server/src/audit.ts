import net from "node:net";

export type AuditEventType =
  | "KMS_DEK_UNWRAP"
  | "KMS_KEY_ROTATION"
  | "PROXY_SQL_INTERCEPT"
  | "CROSS_TENANT_BLOCKED"
  | "BLIND_QUERY_EXEC"
  | "BREACH_DUMP_SIMULATED";

export interface IncomingAuditEventInput {
  type: AuditEventType;
  tenantId?: string;
  source?: "web-client" | "pg-wire-proxy" | "blind-server" | string;
  operation?: string;
  keyVersion?: number;
  fromVersion?: number;
  toVersion?: number;
  provider?: string;
  latencyMs?: number;
  rowsAffected?: number;
  candidatesReceived?: number;
  targetTenantId?: string;
  rowId?: string;
  details?: string;
  [extraKey: string]: unknown;
}

export interface ScrubbedAuditEvent {
  id: string;
  timestamp: string;
  type: AuditEventType;
  tenantId: string;
  source: string;
  operation?: string;
  keyVersion?: number;
  fromVersion?: number;
  toVersion?: number;
  provider?: string;
  latencyMs?: number;
  rowsAffected?: number;
  candidatesReceived?: number;
  targetTenantId?: string;
  rowId?: string;
  details: string;
  scrubbedFieldsCount: number;
}

export interface TenantAuditCounters {
  tenantId: string;
  queries: number;
  dekUnwraps: number;
  keyRotations: number;
  proxyIntercepts: number;
  crossTenantBlocked: number;
}

export interface ProxyEndpointStatus {
  host: string;
  port: number;
  online: boolean;
  protocol: "PostgreSQL Wire v3";
  upstreamEngine: "sqlite" | "postgres";
}

export interface AuditDashboardSnapshot {
  generatedAt: string;
  storageEngine: "sqlite" | "postgres";
  proxyStatus: ProxyEndpointStatus;
  latencyStats: {
    p50Ms: number;
    p95Ms: number;
    sampleCount: number;
  };
  scrubbingStats: {
    enabled: true;
    totalEventsChecked: number;
    totalRedactionsApplied: number;
    plaintextLeaksDetected: number;
  };
  perTenantCounters: TenantAuditCounters[];
  events: ScrubbedAuditEvent[];
}

const FORBIDDEN_AUDIT_KEYS = new Set([
  "titulaire",
  "nom",
  "ville",
  "solde",
  "statut",
  "libelle",
  "numerocompte",
  "mot_cle",
  "key",
  "masterkey",
  "master_key",
  "dek",
  "kek",
  "plaindek",
  "kenc",
  "kidx",
  "krange",
  "secret",
  "plaintext",
  "sql",
  "password",
]);

/**
 * Regex patterns matching plaintext PII (names, cities, clinical facilities,
 * account numbers, FCFA amounts, raw SQL string predicates, hex 256-bit keys).
 */
const PII_TEXT_PATTERNS: readonly RegExp[] = [
  /\b(abidjan|yamoussoukro|bouak[eé]|san-p[eé]dro|korhogo|daloa|gagnoa|abengourou)\b/gi,
  /\b(kouassi|konan|diallo|traor[eé]|ouattara|coulibaly|bamba|n'guessan|koffi|kouadio|b[eé]di[eé]|gnagbo|sainte-anne|bio-lagune|riviera|cardiologie|p[eé]diatrie|chirurgie|dialyse)\b/gi,
  /\bCI93-0142-\d{4}-\d{4}\b/gi,
  /\bCLIN-B-\d{3,8}\b/gi,
  /\b\d[\d\s_]{2,}\s*FCFA\b/gi,
  /\b(?:WHERE|VALUES)\b[\s\S]*?'[^']+'/gi,
  /\b[0-9a-f]{64}\b/gi, // 256-bit hex keys/tokens must not be logged in plaintext audit text
];

export function scrubAuditText(raw: string): {
  cleaned: string;
  redactions: number;
} {
  let cleaned = raw;
  let redactions = 0;

  for (const pattern of PII_TEXT_PATTERNS) {
    cleaned = cleaned.replace(pattern, () => {
      redactions += 1;
      return "[REDACTED_PII]";
    });
  }

  return { cleaned, redactions };
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return Math.round(sorted[idx]! * 1000) / 1000;
}

const VALID_EVENT_TYPES = new Set<AuditEventType>([
  "KMS_DEK_UNWRAP",
  "KMS_KEY_ROTATION",
  "PROXY_SQL_INTERCEPT",
  "CROSS_TENANT_BLOCKED",
  "BLIND_QUERY_EXEC",
  "BREACH_DUMP_SIMULATED",
]);

/**
 * Structured KMS & Zero-Trust Audit Engine with mandatory PII scrubbing,
 * rolling p50/p95 latency tracking, and per-tenant observability counters.
 */
export class KmsAuditEngine {
  private readonly events: ScrubbedAuditEvent[] = [];
  private readonly maxEvents = 200;
  private readonly latencySamples: number[] = [];
  private readonly maxLatencySamples = 500;
  private readonly tenantCounters = new Map<string, TenantAuditCounters>();
  private totalEventsChecked = 0;
  private totalRedactionsApplied = 0;

  constructor() {
    this.ensureTenantCounter("banque_a");
    this.ensureTenantCounter("clinique_b");
  }

  private ensureTenantCounter(tenantId: string): TenantAuditCounters {
    const safeTenant = tenantId.trim() || "banque_a";
    let entry = this.tenantCounters.get(safeTenant);
    if (!entry) {
      entry = {
        tenantId: safeTenant,
        queries: 0,
        dekUnwraps: 0,
        keyRotations: 0,
        proxyIntercepts: 0,
        crossTenantBlocked: 0,
      };
      this.tenantCounters.set(safeTenant, entry);
    }
    return entry;
  }

  public record(input: IncomingAuditEventInput): ScrubbedAuditEvent {
    if (!VALID_EVENT_TYPES.has(input.type)) {
      throw new Error(`Type d'événement d'audit inconnu : "${String(input.type)}".`);
    }

    let redactions = 0;

    // 1. Detect & count any forbidden plaintext/key fields passed in payload (and drop them!)
    for (const key of Object.keys(input)) {
      if (FORBIDDEN_AUDIT_KEYS.has(key.toLowerCase())) {
        redactions += 1;
      }
    }

    const tenantId =
      typeof input.tenantId === "string" && /^[a-z0-9_-]{1,48}$/i.test(input.tenantId.trim())
        ? input.tenantId.trim()
        : "banque_a";

    const rawDetails =
      typeof input.details === "string" && input.details.trim().length > 0
        ? input.details.trim()
        : `${input.type} (${tenantId})`;
    const scrubbedDetails = scrubAuditText(rawDetails);
    redactions += scrubbedDetails.redactions;

    const cleanSource =
      typeof input.source === "string" && input.source.trim().length > 0
        ? scrubAuditText(input.source.trim()).cleaned.slice(0, 40)
        : "blind-server";

    const cleanOperation =
      typeof input.operation === "string" && input.operation.trim().length > 0
        ? scrubAuditText(input.operation.trim()).cleaned.slice(0, 32)
        : undefined;

    const cleanProvider =
      typeof input.provider === "string" && input.provider.trim().length > 0
        ? scrubAuditText(input.provider.trim()).cleaned.slice(0, 40)
        : undefined;

    const cleanRowId =
      typeof input.rowId === "string" && /^[a-z0-9_-]{1,64}$/i.test(input.rowId.trim())
        ? input.rowId.trim()
        : undefined;

    const cleanTargetTenant =
      typeof input.targetTenantId === "string" &&
      /^[a-z0-9_-]{1,48}$/i.test(input.targetTenantId.trim())
        ? input.targetTenantId.trim()
        : undefined;

    const latencyMs =
      typeof input.latencyMs === "number" && Number.isFinite(input.latencyMs) && input.latencyMs >= 0
        ? Math.round(input.latencyMs * 1000) / 1000
        : undefined;

    const event: ScrubbedAuditEvent = {
      id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      type: input.type,
      tenantId,
      source: cleanSource,
      ...(cleanOperation ? { operation: cleanOperation } : {}),
      ...(typeof input.keyVersion === "number" ? { keyVersion: input.keyVersion } : {}),
      ...(typeof input.fromVersion === "number" ? { fromVersion: input.fromVersion } : {}),
      ...(typeof input.toVersion === "number" ? { toVersion: input.toVersion } : {}),
      ...(cleanProvider ? { provider: cleanProvider } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      ...(typeof input.rowsAffected === "number" ? { rowsAffected: input.rowsAffected } : {}),
      ...(typeof input.candidatesReceived === "number"
        ? { candidatesReceived: input.candidatesReceived }
        : {}),
      ...(cleanTargetTenant ? { targetTenantId: cleanTargetTenant } : {}),
      ...(cleanRowId ? { rowId: cleanRowId } : {}),
      details: scrubbedDetails.cleaned,
      scrubbedFieldsCount: redactions,
    };

    this.totalEventsChecked += 1;
    this.totalRedactionsApplied += redactions;

    this.events.unshift(event);
    if (this.events.length > this.maxEvents) {
      this.events.length = this.maxEvents;
    }

    if (latencyMs !== undefined) {
      this.latencySamples.push(latencyMs);
      if (this.latencySamples.length > this.maxLatencySamples) {
        this.latencySamples.shift();
      }
    }

    const counter = this.ensureTenantCounter(tenantId);
    switch (event.type) {
      case "KMS_DEK_UNWRAP":
        counter.dekUnwraps += 1;
        break;
      case "KMS_KEY_ROTATION":
        counter.keyRotations += 1;
        break;
      case "PROXY_SQL_INTERCEPT":
        counter.proxyIntercepts += 1;
        break;
      case "CROSS_TENANT_BLOCKED":
        counter.crossTenantBlocked += 1;
        break;
      case "BLIND_QUERY_EXEC":
        counter.queries += 1;
        break;
      case "BREACH_DUMP_SIMULATED":
        break;
    }

    return event;
  }

  public getLatencyStats(): { p50Ms: number; p95Ms: number; sampleCount: number } {
    const sorted = [...this.latencySamples].sort((a, b) => a - b);
    return {
      p50Ms: percentile(sorted, 50),
      p95Ms: percentile(sorted, 95),
      sampleCount: sorted.length,
    };
  }

  public verifyZeroPlaintextLeak(): number {
    let leaks = 0;
    for (const ev of this.events) {
      const text = JSON.stringify(ev);
      for (const pattern of PII_TEXT_PATTERNS) {
        pattern.lastIndex = 0;
        if (pattern.test(text)) {
          leaks += 1;
          break;
        }
      }
    }
    return leaks;
  }

  public getSnapshot(
    storageEngine: "sqlite" | "postgres",
    proxyStatus: ProxyEndpointStatus,
  ): AuditDashboardSnapshot {
    return {
      generatedAt: new Date().toISOString(),
      storageEngine,
      proxyStatus,
      latencyStats: this.getLatencyStats(),
      scrubbingStats: {
        enabled: true,
        totalEventsChecked: this.totalEventsChecked,
        totalRedactionsApplied: this.totalRedactionsApplied,
        plaintextLeaksDetected: this.verifyZeroPlaintextLeak(),
      },
      perTenantCounters: Array.from(this.tenantCounters.values()),
      events: [...this.events],
    };
  }
}

/**
 * Checks whether the transparent PostgreSQL Wire Protocol TCP proxy is listening on `host:port`.
 */
export function probeTcpProxyStatus(
  host: string,
  port: number,
  upstreamEngine: "sqlite" | "postgres",
  timeoutMs = 200,
): Promise<ProxyEndpointStatus> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;

    const done = (online: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        host,
        port,
        online,
        protocol: "PostgreSQL Wire v3",
        upstreamEngine,
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => done(true));
    socket.once("timeout", () => done(false));
    socket.once("error", () => done(false));
  });
}
