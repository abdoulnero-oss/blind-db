export const PADDING_BLOCK_BYTES = 64;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Pads a UTF-8 string or raw byte array to a strict multiple of 64 bytes
 * before AES-256-GCM encryption to hide exact payload length:
 *
 * Frame layout:
 *   [0..3]              : uint32BE exact payload byte length (L)
 *   [4 .. 4 + L - 1]    : raw UTF-8 payload bytes
 *   [4 + L .. 64*k - 1] : 0x00 deterministic padding bytes
 */
export function padPlaintextTo64Bytes(input: string | Uint8Array): Uint8Array {
  const payload = typeof input === "string" ? encoder.encode(input) : input;
  const minTotal = 4 + payload.byteLength;
  const paddedLength =
    Math.ceil(minTotal / PADDING_BLOCK_BYTES) * PADDING_BLOCK_BYTES;

  const out = new Uint8Array(paddedLength);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, payload.byteLength, false);
  out.set(payload, 4);
  // Remaining bytes [4 + payload.byteLength .. paddedLength - 1] are already 0x00
  return out;
}

/**
 * Removes 64-byte block padding after AES-256-GCM authentication & decryption.
 * Validates block alignment, length header bounds, and zero-filled padding bytes.
 */
export function unpadPlaintextFrom64Bytes(padded: Uint8Array): Uint8Array {
  if (
    padded.byteLength < PADDING_BLOCK_BYTES ||
    padded.byteLength % PADDING_BLOCK_BYTES !== 0
  ) {
    throw new Error(
      `Invalid 64-byte padded plaintext length (${padded.byteLength} bytes).`,
    );
  }

  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const payloadLength = view.getUint32(0, false);

  if (4 + payloadLength > padded.byteLength) {
    throw new Error(
      `Corrupted padding header: declared length ${payloadLength} exceeds frame ${padded.byteLength}.`,
    );
  }

  for (let i = 4 + payloadLength; i < padded.byteLength; i += 1) {
    if (padded[i] !== 0) {
      throw new Error("Non-zero byte encountered in 64-byte padding trailer.");
    }
  }

  return padded.subarray(4, 4 + payloadLength);
}

export function unpadPlaintextUtf8(padded: Uint8Array): string {
  return decoder.decode(unpadPlaintextFrom64Bytes(padded));
}
