import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
} from "node:crypto";
import { hexToBytes } from "./normalize.js";

export const DEK_BYTES = 32;
export const KEK_BYTES = 32;

/**
 * Serialized wrapped Data Encryption Key (DEK) envelope.
 * Safe to store in database metadata or key-ring tables because `wrappedDekB64`
 * is encrypted under the external Key Encryption Key (KEK) and bound to `(tenantId, keyVersion)`.
 */
export interface WrappedDekEnvelope {
  provider: string;
  tenantId: string;
  keyVersion: number;
  wrappedDekB64: string;
  ivB64?: string;
  authTagB64?: string;
  kmsKeyId?: string;
  createdAt: string;
}

/**
 * Abstract Envelope Encryption provider (KEK -> DEK) for multi-tenant deployments.
 */
export interface KeyProvider {
  readonly providerId: string;

  /**
   * Encrypts (wraps) a 32-byte tenant DEK under the Master KEK, cryptographically
   * binding the envelope to `(tenantId, keyVersion)`.
   */
  wrapDek(
    tenantId: string,
    keyVersion: number,
    plainDek: Uint8Array,
  ): Promise<WrappedDekEnvelope>;

  /**
   * Decrypts (unwraps) a 32-byte tenant DEK using the Master KEK, verifying
   * `(tenantId, keyVersion)` authenticity.
   */
  unwrapDek(envelope: WrappedDekEnvelope): Promise<Uint8Array>;
}

/**
 * Overwrites a key buffer in-place with zeros (`0x00`) to minimize sensitive key
 * lifetime in V8 heap / ArrayBuffer memory.
 */
export function zeroizeBuffer(buffer: Uint8Array | Buffer | null | undefined): void {
  if (buffer && buffer.byteLength > 0) {
    buffer.fill(0);
  }
}

function buildDekWrapAad(tenantId: string, keyVersion: number): Buffer {
  if (!tenantId || !Number.isInteger(keyVersion) || keyVersion < 1) {
    throw new Error(
      `Invalid Envelope AAD parameters (tenantId="${tenantId}", keyVersion=${String(keyVersion)}).`,
    );
  }
  return Buffer.from(`blind-db:dek-wrap:${tenantId}:v${keyVersion}`, "utf8");
}

export interface LocalEnvKeyProviderOptions {
  /** 64-char hex Key Encryption Key (32 bytes). Falls back to `process.env[envVarName]`. */
  kekHex?: string;
  /** Environment variable name holding the 64-char hex KEK (default: `BLIND_DB_KEK_HEX`). */
  envVarName?: string;
  /** Allow deterministic fallback dev KEK when env var is unset (default: true for local demo/tests). */
  allowDevFallback?: boolean;
}

const DEFAULT_DEV_KEK_HEX =
  "e94a2c71b80f3d56a1c4e8902b7d5f138a6c4e209b1d7f35c8a0e2469d1b3f57";

/**
 * Default local/environment `KeyProvider` implementing AES-256-GCM Envelope Encryption
 * (`KEK -> DEK`) with strict AAD binding on `tenantId` and `keyVersion`.
 */
export class LocalEnvKeyProvider implements KeyProvider {
  public readonly providerId = "local-env-kek";
  private readonly kek: Buffer;

  constructor(options: LocalEnvKeyProviderOptions = {}) {
    const envName = options.envVarName ?? "BLIND_DB_KEK_HEX";
    const rawHex =
      options.kekHex ??
      process.env[envName] ??
      (options.allowDevFallback !== false ? DEFAULT_DEV_KEK_HEX : undefined);

    if (!rawHex) {
      throw new Error(
        `Missing Key Encryption Key (KEK): set ${envName} (64 hex chars / 32 bytes) or pass kekHex.`,
      );
    }

    const bytes = Buffer.from(hexToBytes(rawHex));
    if (bytes.length !== KEK_BYTES) {
      throw new Error(
        `Invalid KEK length: expected ${KEK_BYTES} bytes (64 hex chars), got ${bytes.length}.`,
      );
    }
    this.kek = bytes;
  }

  public async wrapDek(
    tenantId: string,
    keyVersion: number,
    plainDek: Uint8Array,
  ): Promise<WrappedDekEnvelope> {
    if (plainDek.byteLength !== DEK_BYTES) {
      throw new Error(
        `DEK must be ${DEK_BYTES} bytes, got ${plainDek.byteLength}.`,
      );
    }

    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.kek, iv, {
      authTagLength: 16,
    });
    cipher.setAAD(buildDekWrapAad(tenantId, keyVersion));

    const encrypted = Buffer.concat([cipher.update(plainDek), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      provider: this.providerId,
      tenantId,
      keyVersion,
      wrappedDekB64: encrypted.toString("base64"),
      ivB64: iv.toString("base64"),
      authTagB64: authTag.toString("base64"),
      createdAt: new Date().toISOString(),
    };
  }

  public async unwrapDek(envelope: WrappedDekEnvelope): Promise<Uint8Array> {
    if (!envelope.ivB64 || !envelope.authTagB64) {
      throw new Error("Malformed LocalEnvKeyProvider envelope: missing ivB64 or authTagB64.");
    }

    const iv = Buffer.from(envelope.ivB64, "base64");
    const ciphertext = Buffer.from(envelope.wrappedDekB64, "base64");
    const authTag = Buffer.from(envelope.authTagB64, "base64");

    try {
      const decipher = createDecipheriv("aes-256-gcm", this.kek, iv, {
        authTagLength: 16,
      });
      decipher.setAAD(buildDekWrapAad(envelope.tenantId, envelope.keyVersion));
      decipher.setAuthTag(authTag);

      const unwrapped = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
      ]);
      return new Uint8Array(unwrapped);
    } catch {
      throw new Error(
        `Envelope DEK unwrap failed for tenant="${envelope.tenantId}" v${envelope.keyVersion}: KEK mismatch or tampered tenant/version context.`,
      );
    }
  }

  /**
   * Deterministic initial DEK derivation helper useful for reproducible demos,
   * while rotated versions (`v2`, `v3`, ...) use fresh CSPRNG `randomBytes(32)`.
   */
  public deriveDeterministicTenantDek(
    tenantId: string,
    keyVersion: number,
  ): Uint8Array {
    const digest = createHmac("sha256", this.kek)
      .update(`blind-db:deterministic-dek:${tenantId}:v${keyVersion}`, "utf8")
      .digest();
    return new Uint8Array(digest);
  }
}

/**
 * Minimal AWS KMS client contract compatible with `@aws-sdk/client-kms`
 * (or custom HSM / KMS wrappers) without forcing heavy AWS SDK dependencies at install time.
 */
export interface AwsKmsClientLike {
  encrypt(params: {
    KeyId: string;
    Plaintext: Uint8Array;
    EncryptionContext: Record<string, string>;
  }): Promise<{ CiphertextBlob?: Uint8Array }>;

  decrypt(params: {
    KeyId?: string;
    CiphertextBlob: Uint8Array;
    EncryptionContext: Record<string, string>;
  }): Promise<{ Plaintext?: Uint8Array }>;
}

export interface AwsKmsKeyProviderOptions {
  /** AWS KMS Key ARN or Alias (e.g. `arn:aws:kms:eu-west-3:123456789012:key/...`). */
  kmsKeyId: string;
  /** AWS Region (e.g. `eu-west-3`). */
  region?: string;
  /** Optional injected `@aws-sdk/client-kms` adapter instance. */
  client?: AwsKmsClientLike;
}

/**
 * Production-ready AWS KMS Envelope `KeyProvider` stub/adapter.
 * Binds every wrapped tenant DEK to AWS KMS `EncryptionContext` (`tenantId`, `keyVersion`).
 */
export class AwsKmsKeyProvider implements KeyProvider {
  public readonly providerId = "aws-kms";
  public readonly kmsKeyId: string;
  public readonly region: string;
  private readonly client?: AwsKmsClientLike;

  constructor(options: AwsKmsKeyProviderOptions) {
    if (!options.kmsKeyId.trim()) {
      throw new Error("AwsKmsKeyProvider requires a non-empty kmsKeyId (ARN or alias).");
    }
    this.kmsKeyId = options.kmsKeyId.trim();
    this.region = options.region ?? process.env["AWS_REGION"] ?? "eu-west-3";
    this.client = options.client;
  }

  private buildEncryptionContext(
    tenantId: string,
    keyVersion: number,
  ): Record<string, string> {
    return {
      "blind-db:service": "blind-db",
      "blind-db:tenant_id": tenantId,
      "blind-db:key_version": String(keyVersion),
    };
  }

  private requireClient(): AwsKmsClientLike {
    if (!this.client) {
      throw new Error(
        `AwsKmsKeyProvider (${this.region}, key=${this.kmsKeyId}) requires an injected AWS KMS client adapter. Install "@aws-sdk/client-kms" and pass an adapter wrapping KMSClient.send(EncryptCommand / DecryptCommand).`,
      );
    }
    return this.client;
  }

  public async wrapDek(
    tenantId: string,
    keyVersion: number,
    plainDek: Uint8Array,
  ): Promise<WrappedDekEnvelope> {
    if (plainDek.byteLength !== DEK_BYTES) {
      throw new Error(`DEK must be ${DEK_BYTES} bytes.`);
    }
    const kms = this.requireClient();
    const res = await kms.encrypt({
      KeyId: this.kmsKeyId,
      Plaintext: plainDek,
      EncryptionContext: this.buildEncryptionContext(tenantId, keyVersion),
    });

    if (!res.CiphertextBlob) {
      throw new Error("AWS KMS Encrypt did not return a CiphertextBlob.");
    }

    return {
      provider: this.providerId,
      tenantId,
      keyVersion,
      kmsKeyId: this.kmsKeyId,
      wrappedDekB64: Buffer.from(res.CiphertextBlob).toString("base64"),
      createdAt: new Date().toISOString(),
    };
  }

  public async unwrapDek(envelope: WrappedDekEnvelope): Promise<Uint8Array> {
    const kms = this.requireClient();
    const res = await kms.decrypt({
      KeyId: envelope.kmsKeyId ?? this.kmsKeyId,
      CiphertextBlob: Buffer.from(envelope.wrappedDekB64, "base64"),
      EncryptionContext: this.buildEncryptionContext(
        envelope.tenantId,
        envelope.keyVersion,
      ),
    });

    if (!res.Plaintext || res.Plaintext.byteLength !== DEK_BYTES) {
      throw new Error("AWS KMS Decrypt returned an invalid DEK payload.");
    }
    return new Uint8Array(res.Plaintext);
  }
}

/**
 * Multi-tenant Envelope Keyring managing wrapped DEK versions (`v1`, `v2`, ...)
 * per tenant. Never keeps unwrapped DEKs at rest: unwraps on demand and zeroizes
 * raw DEK buffers right after HKDF subkey derivation.
 */
export class TenantEnvelopeKeyring {
  private readonly provider: KeyProvider;
  private readonly envelopesByTenant = new Map<
    string,
    Map<number, WrappedDekEnvelope>
  >();
  private readonly activeVersionByTenant = new Map<string, number>();

  constructor(provider: KeyProvider) {
    this.provider = provider;
  }

  public async ensureTenantInitialized(
    tenantId: string,
    initialPlainDek?: Uint8Array,
  ): Promise<WrappedDekEnvelope> {
    const existingMap = this.envelopesByTenant.get(tenantId);
    const v1 = existingMap?.get(1);
    if (v1) {
      return v1;
    }

    const dek = initialPlainDek
      ? new Uint8Array(initialPlainDek)
      : randomBytes(DEK_BYTES);
    try {
      const envelope = await this.provider.wrapDek(tenantId, 1, dek);
      const versionMap = new Map<number, WrappedDekEnvelope>([[1, envelope]]);
      this.envelopesByTenant.set(tenantId, versionMap);
      this.activeVersionByTenant.set(tenantId, 1);
      return envelope;
    } finally {
      zeroizeBuffer(dek);
    }
  }

  public getActiveVersion(tenantId: string): number {
    return this.activeVersionByTenant.get(tenantId) ?? 1;
  }

  public getKnownVersions(tenantId: string): number[] {
    const map = this.envelopesByTenant.get(tenantId);
    if (!map) return [];
    return Array.from(map.keys()).sort((a, b) => a - b);
  }

  public getEnvelope(
    tenantId: string,
    keyVersion: number,
  ): WrappedDekEnvelope | undefined {
    return this.envelopesByTenant.get(tenantId)?.get(keyVersion);
  }

  public registerEnvelope(
    envelope: WrappedDekEnvelope,
    makeActive = true,
  ): void {
    let map = this.envelopesByTenant.get(envelope.tenantId);
    if (!map) {
      map = new Map();
      this.envelopesByTenant.set(envelope.tenantId, map);
    }
    map.set(envelope.keyVersion, envelope);
    const currentActive = this.activeVersionByTenant.get(envelope.tenantId) ?? 0;
    if (makeActive && envelope.keyVersion >= currentActive) {
      this.activeVersionByTenant.set(envelope.tenantId, envelope.keyVersion);
    }
  }

  /**
   * Generates a new 32-byte DEK for `tenantId`, wraps it via `KeyProvider` as `v(N+1)`,
   * immediately zeroizes the plaintext DEK buffer, and promotes `v(N+1)` as active
   * while retaining `v1..vN` envelopes so in-flight reads suffer zero downtime.
   */
  public async rotateTenantDek(tenantId: string): Promise<{
    previousVersion: number;
    newVersion: number;
    envelope: WrappedDekEnvelope;
  }> {
    await this.ensureTenantInitialized(tenantId);
    const previousVersion = this.getActiveVersion(tenantId);
    const newVersion = previousVersion + 1;

    const nextDek = randomBytes(DEK_BYTES);
    try {
      const envelope = await this.provider.wrapDek(
        tenantId,
        newVersion,
        nextDek,
      );
      this.registerEnvelope(envelope, true);
      return { previousVersion, newVersion, envelope };
    } finally {
      zeroizeBuffer(nextDek);
    }
  }

  /**
   * Unwraps the requested `(tenantId, keyVersion)` DEK for immediate HKDF derivation.
   * Caller MUST zeroize the returned buffer (or use `withUnwrappedDek`).
   */
  public async unwrapTenantDek(
    tenantId: string,
    keyVersion?: number,
  ): Promise<{ dek: Uint8Array; keyVersion: number }> {
    await this.ensureTenantInitialized(tenantId);
    const targetVersion = keyVersion ?? this.getActiveVersion(tenantId);
    const envelope = this.envelopesByTenant.get(tenantId)?.get(targetVersion);
    if (!envelope) {
      throw new Error(
        `Unknown key_version v${targetVersion} for tenant "${tenantId}".`,
      );
    }
    const dek = await this.provider.unwrapDek(envelope);
    return { dek, keyVersion: targetVersion };
  }
}
