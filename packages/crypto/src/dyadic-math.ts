/**
 * 32-bit unsigned integer domain [0 .. 4_294_967_295] for dyadic range tokens.
 * Supports:
 * - Integer amounts (e.g. FCFA balances from 0 up to > 4.29 billion FCFA)
 * - UNIX epoch timestamps in seconds (`1970-01-01T00:00:00Z` through `2106-02-07T06:28:15Z`)
 */
export const DYADIC_TREE_BITS = 32;
export const MAX_UINT32_RANGE = 0xffffffff; // 4_294_967_295
const MAX_BIG = BigInt(MAX_UINT32_RANGE);

export interface DyadicNode {
  /** Tree depth from 0 (root [0, 2^32-1]) down to 32 (leaf [v, v]). */
  depth: number;
  /** Prefix index at `depth`: `floor(v / 2^(32 - depth))`. */
  index: bigint;
}

export function clampUint32(value: number): bigint {
  if (!Number.isFinite(value)) {
    throw new Error(`Invalid numeric value for dyadic range: ${String(value)}`);
  }
  const floored = Math.floor(value);
  if (floored <= 0) return 0n;
  if (floored >= MAX_UINT32_RANGE) return MAX_BIG;
  return BigInt(floored);
}

/**
 * Normalizes a Date, ISO-8601 string, or numeric UNIX timestamp (seconds or milliseconds)
 * into an unsigned 32-bit UNIX timestamp in seconds suitable for dyadic range indexing.
 */
export function dateToUnixSeconds32(input: Date | string | number): number {
  let epochSeconds: number;

  if (input instanceof Date) {
    const ms = input.getTime();
    if (Number.isNaN(ms)) {
      throw new Error("Invalid Date instance passed to dateToUnixSeconds32.");
    }
    epochSeconds = Math.floor(ms / 1000);
  } else if (typeof input === "string") {
    const trimmed = input.trim();
    if (/^\d+$/.test(trimmed)) {
      const rawNum = Number.parseInt(trimmed, 10);
      epochSeconds = rawNum > MAX_UINT32_RANGE ? Math.floor(rawNum / 1000) : rawNum;
    } else {
      const parsedMs = Date.parse(trimmed);
      if (Number.isNaN(parsedMs)) {
        throw new Error(`Invalid date string for dyadic timestamp range: "${input}"`);
      }
      epochSeconds = Math.floor(parsedMs / 1000);
    }
  } else if (typeof input === "number" && Number.isFinite(input)) {
    // Heuristic: values > 2^32-1 (year 2106 in seconds) are UNIX milliseconds
    epochSeconds =
      input > MAX_UINT32_RANGE ? Math.floor(input / 1000) : Math.floor(input);
  } else {
    throw new Error(`Unsupported date value for dyadic range: ${String(input)}`);
  }

  if (epochSeconds < 0) return 0;
  if (epochSeconds > MAX_UINT32_RANGE) return MAX_UINT32_RANGE;
  return epochSeconds;
}

/**
 * Computes all 33 dyadic ancestor nodes containing integer `value` (depths 0..32).
 */
export function ancestorsForValue32(value: number): DyadicNode[] {
  const v = clampUint32(value);
  const nodes: DyadicNode[] = [];
  for (let depth = 0; depth <= DYADIC_TREE_BITS; depth += 1) {
    const shift = BigInt(DYADIC_TREE_BITS - depth);
    nodes.push({
      depth,
      index: v >> shift,
    });
  }
  return nodes;
}

/**
 * Canonical Best Range Cover (BRC): decomposes `[minInclusive, maxInclusive]`
 * into the minimal set of disjoint dyadic intervals in `[0, 2^32 - 1]`.
 *
 * Guarantees at most `2 * 32 - 2 = 62` intervals (typically 15–26 tokens),
 * with exact mathematical equivalence:
 *   `v in [min, max]  <=>  ancestorsForValue32(v) intersects minimalDyadicCover32(min, max)`
 */
export function minimalDyadicCover32(
  minInclusive: number,
  maxInclusive: number,
): DyadicNode[] {
  const min = clampUint32(Math.ceil(minInclusive));
  const max = clampUint32(Math.floor(maxInclusive));

  if (min > max) {
    return [];
  }

  const cover: DyadicNode[] = [];

  const visit = (depth: number, index: bigint): void => {
    const span = 1n << BigInt(DYADIC_TREE_BITS - depth);
    const nodeStart = index * span;
    const nodeEnd = nodeStart + span - 1n;

    if (nodeEnd < min || nodeStart > max) {
      return;
    }

    if (min <= nodeStart && nodeEnd <= max) {
      cover.push({ depth, index });
      return;
    }

    if (depth < DYADIC_TREE_BITS) {
      visit(depth + 1, index * 2n);
      visit(depth + 1, index * 2n + 1n);
    }
  };

  visit(0, 0n);
  return cover;
}

/**
 * Canonical domain-separated message hashed with `K_range` via HMAC-SHA256.
 */
export function formatDyadicHmacInput(column: string, node: DyadicNode): string {
  return `range:v1:${column}:${node.depth}:${node.index.toString()}`;
}
