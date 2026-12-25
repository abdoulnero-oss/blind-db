import net from "node:net";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_CLINIQUE_B_KEY_HEX,
  DEFAULT_DEMO_MASTER_KEY_HEX,
  DEFAULT_TENANT_ID,
  type DerivedKeySet,
  type KeyProvider,
  LocalEnvKeyProvider,
  TenantEnvelopeKeyring,
  compileEncryptedSqlQuery,
  decryptAndFilterQueryResults,
  deriveSubkeys,
  encryptCompteRow,
  parseMasterKeyHex,
  zeroizeBuffer,
  zeroizeDerivedKeySet,
} from "@blind-db/crypto";
import { parseBlindInsertSql } from "./sql-insert-parser.js";
import {
  ProxyPostgresUpstream,
  ProxySqliteUpstream,
  type ProxyUpstreamStore,
} from "./upstream.js";
import {
  PG_OID_INT8,
  PG_OID_TEXT,
  type PgColumnDef,
  buildStartupHandshakeResponse,
  encodeCommandComplete,
  encodeDataRow,
  encodeEmptyQueryResponse,
  encodeErrorResponse,
  encodeReadyForQuery,
  encodeRowDescription,
  encodeSslRefuse,
  tryParseFrontendMessage,
  tryParseStartupFrame,
} from "./wire-protocol.js";

export interface ProxyAuditEvent {
  type: "KMS_DEK_UNWRAP" | "PROXY_SQL_INTERCEPT" | "CROSS_TENANT_BLOCKED";
  tenantId: string;
  operation?: "INSERT" | "SELECT" | "HANDSHAKE";
  keyVersion?: number;
  provider?: string;
  latencyMs: number;
  upstreamEngine: "sqlite" | "postgres";
  rowsAffected?: number;
  candidatesReceived?: number;
  details: string;
}

export interface BlindPgProxyOptions {
  host?: string;
  port?: number;
  databaseUrl?: string;
  sqlitePath?: string;
  upstream?: ProxyUpstreamStore;
  keyProvider?: KeyProvider;
  keyring?: TenantEnvelopeKeyring;
  defaultTenantId?: string;
  /** Optional hook receiving zero-PII audit telemetry events in real time. */
  onAuditEvent?: (event: ProxyAuditEvent) => void;
}

const COMPTES_COLUMNS: readonly PgColumnDef[] = [
  { name: "id", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "titulaire", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "ville", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "statut", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "solde", dataTypeOid: PG_OID_INT8, typeSize: 8 },
  { name: "libelle", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "numero_compte", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
  { name: "created_at", dataTypeOid: PG_OID_TEXT, typeSize: -1 },
];

function resolveTenantFromStartup(
  params: Record<string, string>,
  fallbackTenant: string,
): string {
  const candidate = (params["database"] ?? params["user"] ?? "").trim().toLowerCase();
  if (candidate === "banque_a" || candidate === "clinique_b") {
    return candidate;
  }
  if (candidate && /^[a-z0-9_-]{1,48}$/.test(candidate) && candidate !== "postgres" && candidate !== "blind_db") {
    return candidate;
  }
  return fallbackTenant;
}

/**
 * Transparent TCP PostgreSQL Wire Protocol v3 Proxy (`node:net`).
 * Standard clients (`psql`, `pg.Client`) connect to `PROXY_PORT` (default `5433`)
 * and issue ordinary SQL `INSERT` / `SELECT` statements. The proxy transparently
 * handles Envelope Encryption (`KEK -> DEK`), 64B padding, Blind Indexes, Bloom
 * filters, dyadic range tokens, AAD verification, and key zeroization.
 */
export class BlindPgWireProxy {
  public readonly host: string;
  public readonly port: number;
  public readonly upstream: ProxyUpstreamStore;
  public readonly keyProvider: KeyProvider;
  public readonly keyring: TenantEnvelopeKeyring;
  private readonly ownsUpstream: boolean;
  private readonly defaultTenantId: string;
  private readonly onAuditEvent?: (event: ProxyAuditEvent) => void;
  private server: net.Server | null = null;
  private activePort = 0;
  private connectionCounter = 0;

  constructor(options: BlindPgProxyOptions = {}) {
    this.host = options.host ?? "127.0.0.1";
    this.port = options.port ?? 5433;
    this.defaultTenantId = options.defaultTenantId ?? DEFAULT_TENANT_ID;
    this.onAuditEvent = options.onAuditEvent;
    this.keyProvider = options.keyProvider ?? new LocalEnvKeyProvider();
    this.keyring = options.keyring ?? new TenantEnvelopeKeyring(this.keyProvider);

    if (options.upstream) {
      this.upstream = options.upstream;
      this.ownsUpstream = false;
    } else if (options.databaseUrl) {
      this.upstream = new ProxyPostgresUpstream(options.databaseUrl);
      this.ownsUpstream = true;
    } else {
      this.upstream = new ProxySqliteUpstream(options.sqlitePath ?? ":memory:");
      this.ownsUpstream = true;
    }
  }

  public get listeningPort(): number {
    return this.activePort;
  }

  public get isRunning(): boolean {
    return this.server !== null && this.server.listening;
  }

  private async ensureDefaultDemoTenants(): Promise<void> {
    // Bind demo tenants to deterministic v1 keys matching the live web demo
    // so rows inserted via `psql` / `pg` on `banque_a` or `clinique_b` can also
    // be read seamlessly in the web UI when sharing the same storage backend!
    await this.keyring.ensureTenantInitialized(
      "banque_a",
      parseMasterKeyHex(DEFAULT_DEMO_MASTER_KEY_HEX),
    );
    await this.keyring.ensureTenantInitialized(
      "clinique_b",
      parseMasterKeyHex(DEFAULT_CLINIQUE_B_KEY_HEX),
    );
  }

  public async start(): Promise<{ host: string; port: number }> {
    await this.upstream.init();
    await this.ensureDefaultDemoTenants();

    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        this.handleConnection(socket);
      });
      server.on("error", reject);
      server.listen(this.port, this.host, () => {
        const addr = server.address();
        this.activePort =
          addr && typeof addr === "object" ? addr.port : this.port;
        this.server = server;
        resolve({ host: this.host, port: this.activePort });
      });
    });
  }

  public async stop(): Promise<void> {
    if (this.server) {
      await new Promise<void>((resolve) => {
        this.server!.close(() => resolve());
      });
      this.server = null;
      this.activePort = 0;
    }
    if (this.ownsUpstream) {
      await this.upstream.close();
    }
  }

  private handleConnection(socket: net.Socket): void {
    this.connectionCounter += 1;
    const pid = 42000 + this.connectionCounter;
    let buffer: Buffer = Buffer.alloc(0);
    let started = false;
    let tenantId = this.defaultTenantId;
    let queue: Promise<void> = Promise.resolve();

    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);

      queue = queue.then(async () => {
        try {
          while (buffer.length > 0) {
            if (!started) {
              const startup = tryParseStartupFrame(buffer);
              if (!startup) break;
              buffer = buffer.subarray(startup.bytesConsumed);

              if (startup.kind === "ssl_request") {
                socket.write(encodeSslRefuse());
                continue;
              }
              if (startup.kind === "cancel_request") {
                socket.end();
                return;
              }

              tenantId = resolveTenantFromStartup(
                startup.packet?.parameters ?? {},
                this.defaultTenantId,
              );
              await this.keyring.ensureTenantInitialized(tenantId);
              started = true;
              socket.write(buildStartupHandshakeResponse(pid));
              continue;
            }

            const parsed = tryParseFrontendMessage(buffer);
            if (!parsed) break;
            buffer = buffer.subarray(parsed.bytesConsumed);

            const { type, payload } = parsed.message;
            if (type === "X") {
              socket.end();
              return;
            }

            if (type === "Q") {
              const nullIdx = payload.indexOf(0);
              const sql = (
                nullIdx >= 0 ? payload.subarray(0, nullIdx) : payload
              ).toString("utf8");
              await this.handleSimpleQuery(socket, tenantId, sql);
              continue;
            }

            // Unsupported extended/copy protocol command: respond cleanly with ErrorResponse
            socket.write(
              Buffer.concat([
                encodeErrorResponse(
                  `Message wire-protocol "${type}" non supporté : utilisez Simple Query (pg simple query ou psql).`,
                  "0A000",
                ),
                encodeReadyForQuery("I"),
              ]),
            );
          }
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          socket.write(
            Buffer.concat([
              encodeErrorResponse(msg, "08P01"),
              encodeReadyForQuery("I"),
            ]),
          );
        }
      });
    });

    socket.on("error", () => {
      // Ignore client disconnects
    });
  }

  private async handleSimpleQuery(
    socket: net.Socket,
    tenantId: string,
    rawSql: string,
  ): Promise<void> {
    const trimmed = rawSql.trim().replace(/;+\s*$/, "").trim();
    if (!trimmed) {
      socket.write(
        Buffer.concat([encodeEmptyQueryResponse(), encodeReadyForQuery("I")]),
      );
      return;
    }

    // Standard client/ORM handshake statements (`SELECT 1`, `SET ...`, `BEGIN`, `COMMIT`, `SHOW ...`)
    if (/^SELECT\s+1$/i.test(trimmed)) {
      socket.write(
        Buffer.concat([
          encodeRowDescription([
            { name: "?column?", dataTypeOid: PG_OID_INT8, typeSize: 8 },
          ]),
          encodeDataRow([1]),
          encodeCommandComplete("SELECT 1"),
          encodeReadyForQuery("I"),
        ]),
      );
      return;
    }

    if (/^(SET|RESET|DISCARD)\b/i.test(trimmed)) {
      socket.write(
        Buffer.concat([encodeCommandComplete("SET"), encodeReadyForQuery("I")]),
      );
      return;
    }
    if (/^BEGIN\b/i.test(trimmed)) {
      socket.write(
        Buffer.concat([encodeCommandComplete("BEGIN"), encodeReadyForQuery("I")]),
      );
      return;
    }
    if (/^COMMIT\b/i.test(trimmed)) {
      socket.write(
        Buffer.concat([encodeCommandComplete("COMMIT"), encodeReadyForQuery("I")]),
      );
      return;
    }
    if (/^SHOW\s+([a-zA-Z0-9_]+)/i.test(trimmed)) {
      const param = /^SHOW\s+([a-zA-Z0-9_]+)/i.exec(trimmed)![1]!.toLowerCase();
      socket.write(
        Buffer.concat([
          encodeRowDescription([
            { name: param, dataTypeOid: PG_OID_TEXT, typeSize: -1 },
          ]),
          encodeDataRow([param === "server_version" ? "16.4 (blind-db-proxy)" : "on"]),
          encodeCommandComplete("SHOW"),
          encodeReadyForQuery("I"),
        ]),
      );
      return;
    }

    try {
      if (/^INSERT\s+INTO\b/i.test(trimmed)) {
        await this.executeEncryptedInsert(socket, tenantId, trimmed);
        return;
      }

      if (/^SELECT\b/i.test(trimmed)) {
        await this.executeEncryptedSelect(socket, tenantId, trimmed);
        return;
      }

      socket.write(
        Buffer.concat([
          encodeErrorResponse(
            "Requête SQL non supportée par blind-db wire proxy. Utilisez INSERT INTO comptes (...) VALUES (...) ou SELECT * FROM comptes [WHERE ...].",
            "0A000",
          ),
          encodeReadyForQuery("I"),
        ]),
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      socket.write(
        Buffer.concat([
          encodeErrorResponse(msg, "42601"),
          encodeReadyForQuery("I"),
        ]),
      );
    }
  }

  private async executeEncryptedInsert(
    socket: net.Socket,
    tenantId: string,
    sql: string,
  ): Promise<void> {
    const t0 = performance.now();
    const parsed = parseBlindInsertSql(sql);

    const tUnwrap0 = performance.now();
    const { dek, keyVersion } = await this.keyring.unwrapTenantDek(tenantId);
    const unwrapMs = Math.round((performance.now() - tUnwrap0) * 1000) / 1000;
    const keys = deriveSubkeys(dek);
    zeroizeBuffer(dek);

    this.onAuditEvent?.({
      type: "KMS_DEK_UNWRAP",
      tenantId,
      keyVersion,
      provider: this.keyProvider.providerId,
      latencyMs: unwrapMs,
      upstreamEngine: this.upstream.engine,
      details: `DEK v${keyVersion} déballée pour INSERT proxy (${parsed.rows.length} ligne(s))`,
    });

    try {
      for (const rowInput of parsed.rows) {
        const { encryptedRow } = encryptCompteRow(rowInput, keys, {
          table: parsed.table,
          tenantId,
          keyVersion,
        });
        await this.upstream.insertEncryptedRow(encryptedRow);
      }
    } finally {
      zeroizeDerivedKeySet(keys);
    }

    const totalMs = Math.round((performance.now() - t0) * 1000) / 1000;
    this.onAuditEvent?.({
      type: "PROXY_SQL_INTERCEPT",
      tenantId,
      operation: "INSERT",
      keyVersion,
      latencyMs: totalMs,
      upstreamEngine: this.upstream.engine,
      rowsAffected: parsed.rows.length,
      details: `INSERT intercepté sur wire-proxy -> ${parsed.rows.length} blob(s) AES-256-GCM paddé(s) 64o écrit(s) (${this.upstream.engine})`,
    });

    socket.write(
      Buffer.concat([
        encodeCommandComplete(`INSERT 0 ${parsed.rows.length}`),
        encodeReadyForQuery("I"),
      ]),
    );
  }

  private async executeEncryptedSelect(
    socket: net.Socket,
    tenantId: string,
    sql: string,
  ): Promise<void> {
    const t0 = performance.now();
    await this.keyring.ensureTenantInitialized(tenantId);
    const versions = this.keyring.getKnownVersions(tenantId);
    const keyMap = new Map<number, DerivedKeySet>();

    const tUnwrap0 = performance.now();
    for (const ver of versions) {
      const { dek } = await this.keyring.unwrapTenantDek(tenantId, ver);
      try {
        keyMap.set(ver, deriveSubkeys(dek));
      } finally {
        zeroizeBuffer(dek);
      }
    }
    const unwrapMs = Math.round((performance.now() - tUnwrap0) * 1000) / 1000;

    this.onAuditEvent?.({
      type: "KMS_DEK_UNWRAP",
      tenantId,
      keyVersion: this.keyring.getActiveVersion(tenantId),
      provider: this.keyProvider.providerId,
      latencyMs: unwrapMs,
      upstreamEngine: this.upstream.engine,
      details: `DEK (${versions.map((v) => `v${v}`).join(", ")}) déballée(s) pour SELECT proxy`,
    });

    try {
      const { parsed, payload } = compileEncryptedSqlQuery(sql, keyMap, tenantId);
      const { rows: encryptedCandidates } =
        await this.upstream.executeBlindQuery(payload);

      const { rows: plainRows, candidatesReceived } =
        decryptAndFilterQueryResults(
          encryptedCandidates,
          parsed,
          keyMap,
          tenantId,
        );

      const frames: Buffer[] = [encodeRowDescription(COMPTES_COLUMNS)];
      for (const r of plainRows) {
        frames.push(
          encodeDataRow([
            r.id,
            r.titulaire,
            r.ville,
            r.statut,
            r.solde,
            r.libelle,
            r.numeroCompte,
            r.createdAt,
          ]),
        );
      }
      frames.push(encodeCommandComplete(`SELECT ${plainRows.length}`));
      frames.push(encodeReadyForQuery("I"));
      socket.write(Buffer.concat(frames));

      const totalMs = Math.round((performance.now() - t0) * 1000) / 1000;
      this.onAuditEvent?.({
        type: "PROXY_SQL_INTERCEPT",
        tenantId,
        operation: "SELECT",
        keyVersion: this.keyring.getActiveVersion(tenantId),
        latencyMs: totalMs,
        upstreamEngine: this.upstream.engine,
        candidatesReceived,
        rowsAffected: plainRows.length,
        details: `SELECT intercepté -> ${candidatesReceived} candidat(s) aveugle(s) -> ${plainRows.length} DataRow(s) déchiffré(s)`,
      });
    } finally {
      for (const ks of keyMap.values()) {
        zeroizeDerivedKeySet(ks);
      }
      keyMap.clear();
    }
  }
}

export function createBlindPgProxy(
  options: BlindPgProxyOptions = {},
): BlindPgWireProxy {
  return new BlindPgWireProxy(options);
}

export * from "./wire-protocol.js";
export * from "./sql-insert-parser.js";
export * from "./upstream.js";
