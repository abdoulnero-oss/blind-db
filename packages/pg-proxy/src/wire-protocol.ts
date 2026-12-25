/**
 * Low-level PostgreSQL Frontend/Backend Wire Protocol v3.0 binary encoder & frame parser.
 * Implements: SSLRequest (80877103), StartupMessage (196608), AuthenticationOk ('R'),
 * ParameterStatus ('S'), BackendKeyData ('K'), ReadyForQuery ('Z'), Simple Query ('Q'),
 * RowDescription ('T'), DataRow ('D'), CommandComplete ('C'), EmptyQueryResponse ('I'),
 * ErrorResponse ('E'), and Terminate ('X').
 */

export const PG_PROTOCOL_V3 = 196608; // (3 << 16) | 0
export const PG_SSL_REQUEST_CODE = 80877103; // (1234 << 16) | 5679
export const PG_CANCEL_REQUEST_CODE = 80877102;

export const PG_OID_TEXT = 25;
export const PG_OID_INT4 = 23;
export const PG_OID_INT8 = 20;

export interface PgStartupPacket {
  protocolVersion: number;
  parameters: Record<string, string>;
}

export interface PgColumnDef {
  name: string;
  dataTypeOid: number;
  typeSize: number;
}

export interface PgFrontendMessage {
  type: string;
  payload: Buffer;
}

/**
 * Parses a startup packet (initial frame without a 1-byte type tag).
 * Returns `null` if more TCP bytes are required.
 */
export function tryParseStartupFrame(buffer: Buffer): {
  kind: "ssl_request" | "cancel_request" | "startup";
  packet?: PgStartupPacket;
  bytesConsumed: number;
} | null {
  if (buffer.length < 8) return null;
  const length = buffer.readInt32BE(0);
  if (length < 8 || length > 65536) {
    throw new Error(`Invalid PostgreSQL StartupMessage length: ${length}`);
  }
  if (buffer.length < length) return null;

  const code = buffer.readInt32BE(4);
  if (code === PG_SSL_REQUEST_CODE) {
    return { kind: "ssl_request", bytesConsumed: length };
  }
  if (code === PG_CANCEL_REQUEST_CODE) {
    return { kind: "cancel_request", bytesConsumed: length };
  }
  if (code !== PG_PROTOCOL_V3) {
    throw new Error(`Unsupported PostgreSQL wire protocol version: ${code}`);
  }

  const parameters: Record<string, string> = {};
  let offset = 8;
  while (offset < length - 1) {
    const keyEnd = buffer.indexOf(0, offset);
    if (keyEnd === -1 || keyEnd >= length) break;
    const key = buffer.subarray(offset, keyEnd).toString("utf8");
    offset = keyEnd + 1;
    if (!key) break;

    const valEnd = buffer.indexOf(0, offset);
    if (valEnd === -1 || valEnd >= length) break;
    const value = buffer.subarray(offset, valEnd).toString("utf8");
    offset = valEnd + 1;
    parameters[key] = value;
  }

  return {
    kind: "startup",
    packet: { protocolVersion: code, parameters },
    bytesConsumed: length,
  };
}

/**
 * Parses a standard post-startup frontend message (`1-byte type + int32BE length + payload`).
 * Returns `null` if more TCP bytes are needed.
 */
export function tryParseFrontendMessage(buffer: Buffer): {
  message: PgFrontendMessage;
  bytesConsumed: number;
} | null {
  if (buffer.length < 5) return null;
  const type = String.fromCharCode(buffer[0]!);
  const length = buffer.readInt32BE(1);
  if (length < 4 || length > 16 * 1024 * 1024) {
    throw new Error(`Invalid PostgreSQL message length: ${length}`);
  }
  const totalBytes = 1 + length;
  if (buffer.length < totalBytes) return null;

  const payload = buffer.subarray(5, totalBytes);
  return {
    message: { type, payload },
    bytesConsumed: totalBytes,
  };
}

function frameBackendMessage(typeChar: string, body: Buffer): Buffer {
  const out = Buffer.allocUnsafe(1 + 4 + body.length);
  out[0] = typeChar.charCodeAt(0);
  out.writeInt32BE(4 + body.length, 1);
  body.copy(out, 5);
  return out;
}

export function encodeSslRefuse(): Buffer {
  return Buffer.from("N", "ascii");
}

export function encodeAuthenticationOk(): Buffer {
  const body = Buffer.allocUnsafe(4);
  body.writeInt32BE(0, 0);
  return frameBackendMessage("R", body);
}

export function encodeParameterStatus(key: string, value: string): Buffer {
  const kBuf = Buffer.from(key, "utf8");
  const vBuf = Buffer.from(value, "utf8");
  const body = Buffer.concat([kBuf, Buffer.from([0]), vBuf, Buffer.from([0])]);
  return frameBackendMessage("S", body);
}

export function encodeBackendKeyData(pid: number, secretKey: number): Buffer {
  const body = Buffer.allocUnsafe(8);
  body.writeInt32BE(pid & 0x7fffffff, 0);
  body.writeInt32BE(secretKey & 0x7fffffff, 4);
  return frameBackendMessage("K", body);
}

export function encodeReadyForQuery(status: "I" | "T" | "E" = "I"): Buffer {
  return frameBackendMessage("Z", Buffer.from(status, "ascii"));
}

export function encodeRowDescription(columns: readonly PgColumnDef[]): Buffer {
  const parts: Buffer[] = [];
  const countBuf = Buffer.allocUnsafe(2);
  countBuf.writeInt16BE(columns.length, 0);
  parts.push(countBuf);

  for (let i = 0; i < columns.length; i += 1) {
    const col = columns[i]!;
    const nameBuf = Buffer.from(col.name, "utf8");
    const meta = Buffer.allocUnsafe(18);
    meta.writeInt32BE(0, 0); // table OID
    meta.writeInt16BE(i + 1, 4); // column attribute number
    meta.writeInt32BE(col.dataTypeOid, 6); // data type OID
    meta.writeInt16BE(col.typeSize, 10); // data type size (-1 for text, 8 for int8)
    meta.writeInt32BE(-1, 12); // type modifier
    meta.writeInt16BE(0, 16); // format code: 0 = text
    parts.push(nameBuf, Buffer.from([0]), meta);
  }

  return frameBackendMessage("T", Buffer.concat(parts));
}

export function encodeDataRow(values: readonly (string | number | null | undefined)[]): Buffer {
  const parts: Buffer[] = [];
  const countBuf = Buffer.allocUnsafe(2);
  countBuf.writeInt16BE(values.length, 0);
  parts.push(countBuf);

  for (const val of values) {
    if (val === null || val === undefined) {
      const nullLen = Buffer.allocUnsafe(4);
      nullLen.writeInt32BE(-1, 0);
      parts.push(nullLen);
    } else {
      const strBuf = Buffer.from(String(val), "utf8");
      const lenBuf = Buffer.allocUnsafe(4);
      lenBuf.writeInt32BE(strBuf.length, 0);
      parts.push(lenBuf, strBuf);
    }
  }

  return frameBackendMessage("D", Buffer.concat(parts));
}

export function encodeCommandComplete(tag: string): Buffer {
  return frameBackendMessage("C", Buffer.concat([Buffer.from(tag, "utf8"), Buffer.from([0])]));
}

export function encodeEmptyQueryResponse(): Buffer {
  return frameBackendMessage("I", Buffer.alloc(0));
}

export function encodeErrorResponse(
  message: string,
  sqlState = "42601",
  severity = "ERROR",
): Buffer {
  const fields: Buffer[] = [
    Buffer.from("S", "ascii"),
    Buffer.from(severity, "utf8"),
    Buffer.from([0]),
    Buffer.from("V", "ascii"),
    Buffer.from(severity, "utf8"),
    Buffer.from([0]),
    Buffer.from("C", "ascii"),
    Buffer.from(sqlState, "utf8"),
    Buffer.from([0]),
    Buffer.from("M", "ascii"),
    Buffer.from(message, "utf8"),
    Buffer.from([0]),
    Buffer.from([0]), // terminator
  ];
  return frameBackendMessage("E", Buffer.concat(fields));
}

export function buildStartupHandshakeResponse(pid = 42001): Buffer {
  return Buffer.concat([
    encodeAuthenticationOk(),
    encodeParameterStatus("server_version", "16.4 (blind-db-wire-proxy)"),
    encodeParameterStatus("server_encoding", "UTF8"),
    encodeParameterStatus("client_encoding", "UTF8"),
    encodeParameterStatus("DateStyle", "ISO, MDY"),
    encodeParameterStatus("standard_conforming_strings", "on"),
    encodeParameterStatus("integer_datetimes", "on"),
    encodeBackendKeyData(pid, 0x51a7c311),
    encodeReadyForQuery("I"),
  ]);
}
