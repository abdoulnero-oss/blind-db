export const BLOOM_BIT_SIZE = 256;
export const BLOOM_BYTE_SIZE = BLOOM_BIT_SIZE / 8; // 32 bytes = 64 hex chars
export const BLOOM_HASH_FUNCTIONS = 4;

/**
 * Normalizes a string for exact Blind Index matching and keyword tokenization:
 * - Unicode NFD decomposition + diacritic stripping (e.g. "Bouaké" -> "bouake", "Épargne" -> "epargne")
 * - Trimmed + collapsed internal whitespace + lowercased
 */
export function normalizeIndexValue(input: string): string {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .trim()
    .replace(/\s+/g, " ")
    .toLowerCase();
}

/**
 * Extracts normalized searchable keyword tokens (length >= 2) from one or more text fields
 * (such as `titulaire` + `libelle`) for insertion into the 256-bit encrypted Bloom filter.
 */
export function tokenizeKeywords(...fields: readonly string[]): string[] {
  const tokens = new Set<string>();

  for (const field of fields) {
    const normalized = normalizeIndexValue(field);
    if (!normalized) continue;

    const parts = normalized.split(/[^a-z0-9]+/);
    for (const part of parts) {
      if (part.length >= 2) {
        tokens.add(part);
      }
    }
  }

  return Array.from(tokens);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error(`Invalid hexadecimal string (length=${clean.length}).`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Sets a single bit position [0..255] inside a 32-byte Bloom bitarray.
 */
export function setBloomBit(bloomBytes: Uint8Array, bitPosition: number): void {
  const pos = ((bitPosition % BLOOM_BIT_SIZE) + BLOOM_BIT_SIZE) % BLOOM_BIT_SIZE;
  const byteIndex = pos >>> 3;
  const bitMask = 1 << (pos & 7);
  bloomBytes[byteIndex] = (bloomBytes[byteIndex] ?? 0) | bitMask;
}

/**
 * Counts how many bits are set to 1 in a 256-bit hex-encoded Bloom filter.
 */
export function countBloomBitsSet(bloomHex: string): number {
  const bytes = hexToBytes(bloomHex);
  let count = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    let b = bytes[i] ?? 0;
    while (b > 0) {
      b &= b - 1;
      count += 1;
    }
  }
  return count;
}

/**
 * Bitwise Bloom membership check: returns true iff `(rowBloom & queryMask) === queryMask`.
 * Can be executed blindly on hex strings without any cryptographic key.
 */
export function matchesBloomMaskHex(rowBloomHex: string, queryMaskHex: string): boolean {
  if (rowBloomHex.length !== BLOOM_BYTE_SIZE * 2 || queryMaskHex.length !== BLOOM_BYTE_SIZE * 2) {
    return false;
  }
  const rowBytes = hexToBytes(rowBloomHex);
  const maskBytes = hexToBytes(queryMaskHex);
  for (let i = 0; i < BLOOM_BYTE_SIZE; i += 1) {
    const r = rowBytes[i] ?? 0;
    const m = maskBytes[i] ?? 0;
    if ((r & m) !== m) {
      return false;
    }
  }
  return true;
}
