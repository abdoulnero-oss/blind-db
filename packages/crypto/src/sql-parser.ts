import { MAX_UINT32_RANGE, dateToUnixSeconds32 } from "./dyadic-math.js";
import { normalizeIndexValue, tokenizeKeywords } from "./normalize.js";
import {
  type ComptePlaintext,
  DEFAULT_TABLE_NAME,
  type ParsedSqlQuery,
  type SqlWhereClause,
} from "./types.js";

/**
 * Parses a client-side SQL SELECT query over `comptes` into structured clauses
 * that can be compiled into blind tokens (`HMAC`, `Bloom`, `Dyadic Range` for integers & UNIX dates)
 * and re-verified locally after decryption.
 */
export function parseBlindSql(rawSql: string): ParsedSqlQuery {
  const cleaned = rawSql.trim().replace(/;+\s*$/, "").trim();
  if (!cleaned) {
    throw new Error("La requête SQL ne peut pas être vide.");
  }

  const headerMatch =
    /^SELECT\s+\*\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_]*)(?:\s+(.*))?$/is.exec(cleaned);
  if (!headerMatch) {
    throw new Error(
      "Syntaxe SQL non supportée. Utilisez : SELECT * FROM comptes [WHERE ...] [ORDER BY solde ASC|DESC] [LIMIT N]",
    );
  }

  const table = (headerMatch[1] ?? DEFAULT_TABLE_NAME).toLowerCase();
  if (table !== DEFAULT_TABLE_NAME) {
    throw new Error(
      `Table inconnue "${table}". Seule la table chiffrée "${DEFAULT_TABLE_NAME}" est disponible.`,
    );
  }

  let remainder = (headerMatch[2] ?? "").trim();
  let limit: number | undefined;
  let orderBySolde: "ASC" | "DESC" | undefined;

  const limitMatch = /\bLIMIT\s+(\d+)\s*$/i.exec(remainder);
  if (limitMatch) {
    limit = Number.parseInt(limitMatch[1] ?? "0", 10);
    remainder = remainder.slice(0, limitMatch.index).trim();
  }

  const orderMatch = /\bORDER\s+BY\s+solde(?:\s+(ASC|DESC))?\s*$/i.exec(remainder);
  if (orderMatch) {
    orderBySolde =
      (orderMatch[1] ?? "ASC").toUpperCase() === "DESC" ? "DESC" : "ASC";
    remainder = remainder.slice(0, orderMatch.index).trim();
  }

  if (!remainder) {
    return {
      rawSql,
      table,
      clauses: [],
      ...(orderBySolde ? { orderBySolde } : {}),
      ...(limit !== undefined ? { limit } : {}),
    };
  }

  const whereMatch = /^WHERE\s+([\s\S]+)$/i.exec(remainder);
  if (!whereMatch) {
    throw new Error(`Clause SQL inattendue près de : "${remainder}"`);
  }

  const whereBody = (whereMatch[1] ?? "").trim();
  const rawConditions = splitWhereAndClauses(whereBody);
  const clauses: SqlWhereClause[] = rawConditions.map(parseSingleCondition);

  return {
    rawSql,
    table,
    clauses,
    ...(orderBySolde ? { orderBySolde } : {}),
    ...(limit !== undefined ? { limit } : {}),
  };
}

function splitWhereAndClauses(whereBody: string): string[] {
  const parts: string[] = [];
  let current = "";
  let i = 0;
  let inQuotes = false;
  let pendingBetweenAnd = false;

  while (i < whereBody.length) {
    const ch = whereBody[i] ?? "";

    if (ch === "'") {
      inQuotes = !inQuotes;
      current += ch;
      i += 1;
      continue;
    }

    if (!inQuotes) {
      const slice = whereBody.slice(i);
      const betweenHit = /^BETWEEN\b/i.exec(slice);
      if (betweenHit && (i === 0 || /\s/.test(whereBody[i - 1] ?? ""))) {
        pendingBetweenAnd = true;
        current += betweenHit[0];
        i += betweenHit[0].length;
        continue;
      }

      const andHit = /^AND\b/i.exec(slice);
      if (andHit && (i === 0 || /\s/.test(whereBody[i - 1] ?? ""))) {
        if (pendingBetweenAnd) {
          pendingBetweenAnd = false;
          current += andHit[0];
          i += andHit[0].length;
          continue;
        }
        const trimmed = current.trim();
        if (!trimmed) {
          throw new Error("Condition vide autour de l'opérateur AND.");
        }
        parts.push(trimmed);
        current = "";
        i += andHit[0].length;
        continue;
      }
    }

    current += ch;
    i += 1;
  }

  const tail = current.trim();
  if (!tail) {
    throw new Error("Condition WHERE incomplète.");
  }
  parts.push(tail);
  return parts;
}

function unquoteSqlString(rawLiteral: string): string {
  const trimmed = rawLiteral.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  throw new Error(
    `Valeur texte attendue entre apostrophes (ex: 'Abidjan'), reçu : ${rawLiteral}`,
  );
}

function parseNumericAmount(rawNum: string): number {
  const normalized = rawNum.replace(/[\s_]/g, "");
  if (!/^\d+$/.test(normalized)) {
    throw new Error(
      `Montant numérique entier attendu (en FCFA), reçu : "${rawNum}".`,
    );
  }
  const value = Number.parseInt(normalized, 10);
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_UINT32_RANGE) {
    throw new Error(
      `Montant hors plage 32 bits [0 .. ${MAX_UINT32_RANGE}] : ${rawNum}`,
    );
  }
  return value;
}

function parseDateLiteralToUnix(rawToken: string): number {
  const trimmed = rawToken.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return dateToUnixSeconds32(unquoteSqlString(trimmed));
  }
  return dateToUnixSeconds32(Number.parseInt(trimmed, 10));
}

function buildRangeBounds(
  op: ">" | ">=" | "<" | "<=" | "=",
  val: number,
): { minInclusive: number; maxInclusive: number } {
  switch (op) {
    case ">":
      return {
        minInclusive: Math.min(val + 1, MAX_UINT32_RANGE),
        maxInclusive: val >= MAX_UINT32_RANGE ? -1 : MAX_UINT32_RANGE,
      };
    case ">=":
      return { minInclusive: val, maxInclusive: MAX_UINT32_RANGE };
    case "<":
      return { minInclusive: 0, maxInclusive: val - 1 };
    case "<=":
      return { minInclusive: 0, maxInclusive: val };
    case "=":
      return { minInclusive: val, maxInclusive: val };
  }
}

function parseSingleCondition(cond: string): SqlWhereClause {
  // 1a. BETWEEN on solde: solde BETWEEN A AND B
  const betweenMatch =
    /^solde\s+BETWEEN\s+([0-9_]+)\s+AND\s+([0-9_]+)$/i.exec(cond);
  if (betweenMatch) {
    const a = parseNumericAmount(betweenMatch[1] ?? "0");
    const b = parseNumericAmount(betweenMatch[2] ?? "0");
    return {
      kind: "range",
      column: "solde",
      valueType: "integer",
      operator: "BETWEEN",
      minInclusive: Math.min(a, b),
      maxInclusive: Math.max(a, b),
    };
  }

  // 1b. BETWEEN on created_at (UNIX date dyadic range): created_at BETWEEN '2026-11-01' AND '2026-12-01'
  const dateBetweenMatch =
    /^created_at\s+BETWEEN\s+('[^']*'|\d+)\s+AND\s+('[^']*'|\d+)$/i.exec(cond);
  if (dateBetweenMatch) {
    const a = parseDateLiteralToUnix(dateBetweenMatch[1] ?? "0");
    const b = parseDateLiteralToUnix(dateBetweenMatch[2] ?? "0");
    return {
      kind: "range",
      column: "created_at",
      valueType: "date",
      operator: "BETWEEN",
      minInclusive: Math.min(a, b),
      maxInclusive: Math.max(a, b),
    };
  }

  // 2a. Numeric comparison on solde: >, >=, <, <=, =
  const rangeMatch = /^solde\s*(>=|<=|>|<|=)\s*([0-9_]+)$/i.exec(cond);
  if (rangeMatch) {
    const op = rangeMatch[1] as ">" | ">=" | "<" | "<=" | "=";
    const val = parseNumericAmount(rangeMatch[2] ?? "0");
    return {
      kind: "range",
      column: "solde",
      valueType: "integer",
      operator: op,
      ...buildRangeBounds(op, val),
    };
  }

  // 2b. Date comparison on created_at: >, >=, <, <=, =
  const dateRangeMatch =
    /^created_at\s*(>=|<=|>|<|=)\s*('[^']*'|\d+)$/i.exec(cond);
  if (dateRangeMatch) {
    const op = dateRangeMatch[1] as ">" | ">=" | "<" | "<=" | "=";
    const val = parseDateLiteralToUnix(dateRangeMatch[2] ?? "0");
    return {
      kind: "range",
      column: "created_at",
      valueType: "date",
      operator: op,
      ...buildRangeBounds(op, val),
    };
  }

  // 3. LIKE keyword search on nom / titulaire / libelle / mot_cle
  const likeMatch =
    /^(mot_cle|titulaire|nom|libelle)\s+LIKE\s+('(?:''|[^'])*')$/i.exec(cond);
  if (likeMatch) {
    const col = (likeMatch[1] ?? "mot_cle").toLowerCase() as
      | "mot_cle"
      | "titulaire"
      | "nom"
      | "libelle";
    const literal = unquoteSqlString(likeMatch[2] ?? "''")
      .replace(/^%+/, "")
      .replace(/%+$/, "");
    if (!literal.trim()) {
      throw new Error("Le mot-clé LIKE ne peut pas être vide.");
    }
    return {
      kind: "keyword",
      column: col,
      keyword: literal.trim(),
    };
  }

  // 4. Equality on ville, statut, or mot_cle / nom / titulaire / libelle
  const eqMatch =
    /^([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*('(?:''|[^'])*')$/i.exec(cond);
  if (eqMatch) {
    const col = (eqMatch[1] ?? "").toLowerCase();
    const val = unquoteSqlString(eqMatch[2] ?? "''");

    if (col === "ville" || col === "statut") {
      return {
        kind: "exact",
        column: col,
        value: val,
      };
    }

    if (
      col === "mot_cle" ||
      col === "titulaire" ||
      col === "nom" ||
      col === "libelle"
    ) {
      return {
        kind: "keyword",
        column: col,
        keyword: val,
      };
    }

    throw new Error(
      `Colonne non indexée "${col}". Colonnes supportées : ville, statut, solde, created_at, mot_cle (ou nom/titulaire/libelle).`,
    );
  }

  throw new Error(
    `Condition SQL invalide ou non supportée : "${cond}". Exemples : solde > 500000, created_at >= '2026-11-15', ville = 'Abidjan', mot_cle = 'Kouassi'.`,
  );
}

/**
 * Evaluates all SQL predicates locally on the decrypted plaintext record.
 */
export function matchesPlaintextQuery(
  record: ComptePlaintext,
  parsed: ParsedSqlQuery,
): boolean {
  for (const clause of parsed.clauses) {
    if (clause.kind === "exact") {
      const actual =
        clause.column === "ville" ? record.ville : record.statut;
      if (normalizeIndexValue(actual) !== normalizeIndexValue(clause.value)) {
        return false;
      }
    } else if (clause.kind === "keyword") {
      const queryTokens = tokenizeKeywords(clause.keyword);
      const haystack =
        clause.column === "titulaire" || clause.column === "nom"
          ? normalizeIndexValue(record.titulaire)
          : clause.column === "libelle"
            ? normalizeIndexValue(record.libelle)
            : normalizeIndexValue(`${record.titulaire} ${record.libelle}`);

      const recordTokens = new Set(
        clause.column === "titulaire" || clause.column === "nom"
          ? tokenizeKeywords(record.titulaire)
          : clause.column === "libelle"
            ? tokenizeKeywords(record.libelle)
            : tokenizeKeywords(record.titulaire, record.libelle),
      );

      for (const qt of queryTokens) {
        if (!recordTokens.has(qt) && !haystack.includes(qt)) {
          return false;
        }
      }
    } else if (clause.kind === "range") {
      const actualVal =
        clause.column === "created_at"
          ? dateToUnixSeconds32(record.createdAt)
          : record.solde;
      if (
        actualVal < clause.minInclusive ||
        actualVal > clause.maxInclusive
      ) {
        return false;
      }
    }
  }

  return true;
}

export function applyPostDecryptionOrderAndLimit(
  rows: readonly ComptePlaintext[],
  parsed: ParsedSqlQuery,
): ComptePlaintext[] {
  const copy = [...rows];
  if (parsed.orderBySolde) {
    const dir = parsed.orderBySolde === "DESC" ? -1 : 1;
    copy.sort((a, b) => (a.solde - b.solde) * dir);
  } else {
    copy.sort((a, b) => b.solde - a.solde);
  }

  if (parsed.limit !== undefined && parsed.limit >= 0) {
    return copy.slice(0, parsed.limit);
  }
  return copy;
}
