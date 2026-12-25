import type { NewCompteInput } from "@blind-db/crypto";

export interface ParsedInsertStatement {
  table: string;
  rows: NewCompteInput[];
}

function splitTopLevelSqlList(raw: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inSingleQuotes = false;
  let depth = 0;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === "'") {
      current += ch;
      if (inSingleQuotes && raw[i + 1] === "'") {
        current += "'";
        i += 1;
      } else {
        inSingleQuotes = !inSingleQuotes;
      }
      continue;
    }

    if (!inSingleQuotes) {
      if (ch === "(") depth += 1;
      else if (ch === ")") depth -= 1;
      else if (ch === "," && depth === 0) {
        parts.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }

  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

function parseSqlLiteral(token: string): string | number | null {
  const trimmed = token.trim();
  if (/^NULL$/i.test(trimmed)) {
    return null;
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }
  throw new Error(`Littéral SQL INSERT non supporté : "${token}"`);
}

function extractValueTuples(valuesClause: string): string[][] {
  const tuples: string[][] = [];
  let i = 0;
  while (i < valuesClause.length) {
    while (i < valuesClause.length && /[\s,]/.test(valuesClause[i]!)) {
      i += 1;
    }
    if (i >= valuesClause.length) break;
    if (valuesClause[i] !== "(") {
      throw new Error(`Parenthèse ouvrante attendue dans VALUES près de "${valuesClause.slice(i, i + 20)}"`);
    }

    i += 1; // skip '('
    const start = i;
    let inQuotes = false;
    let depth = 1;
    while (i < valuesClause.length && depth > 0) {
      const ch = valuesClause[i]!;
      if (ch === "'") {
        if (inQuotes && valuesClause[i + 1] === "'") {
          i += 2;
          continue;
        }
        inQuotes = !inQuotes;
      } else if (!inQuotes) {
        if (ch === "(") depth += 1;
        else if (ch === ")") depth -= 1;
      }
      i += 1;
    }

    if (depth !== 0) {
      throw new Error("Parenthèse non fermée dans la clause VALUES.");
    }

    const inner = valuesClause.slice(start, i - 1);
    tuples.push(splitTopLevelSqlList(inner));
  }

  if (tuples.length === 0) {
    throw new Error("Aucune ligne trouvée dans la clause VALUES.");
  }
  return tuples;
}

const DEFAULT_INSERT_COLUMNS = [
  "titulaire",
  "ville",
  "statut",
  "solde",
  "libelle",
] as const;

/**
 * Parses `INSERT INTO comptes [(col1, col2, ...)] VALUES (...), (...)`
 * into typed `NewCompteInput[]` records ready for client-side encryption.
 */
export function parseBlindInsertSql(rawSql: string): ParsedInsertStatement {
  const cleaned = rawSql.trim().replace(/;+\s*$/, "").trim();
  const match =
    /^INSERT\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:\(([^)]+)\))?\s*VALUES\s+([\s\S]+)$/i.exec(
      cleaned,
    );

  if (!match) {
    throw new Error(
      "Syntaxe INSERT non supportée. Exemple : INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Kouassi', 'Abidjan', 'VIP', 1500000, 'Compte Pro')",
    );
  }

  const table = (match[1] ?? "comptes").toLowerCase();
  if (table !== "comptes") {
    throw new Error(`Table non blindée "${table}". Seule "comptes" est configurée.`);
  }

  const columns = match[2]
    ? match[2]
        .split(",")
        .map((c) => c.trim().replace(/^"|"$/g, "").toLowerCase())
    : [...DEFAULT_INSERT_COLUMNS];

  const tuples = extractValueTuples((match[3] ?? "").trim());
  const rows: NewCompteInput[] = [];

  for (const tuple of tuples) {
    if (tuple.length !== columns.length) {
      throw new Error(
        `Nombre de valeurs (${tuple.length}) différent du nombre de colonnes (${columns.length}).`,
      );
    }

    const map: Record<string, string | number | null> = {};
    for (let idx = 0; idx < columns.length; idx += 1) {
      map[columns[idx]!] = parseSqlLiteral(tuple[idx]!);
    }

    const titulaire = String(map["titulaire"] ?? map["nom"] ?? "").trim();
    const ville = String(map["ville"] ?? "Abidjan").trim();
    const statut = String(map["statut"] ?? "Standard").trim();
    const soldeRaw = map["solde"];
    const solde =
      typeof soldeRaw === "number"
        ? Math.floor(soldeRaw)
        : Number.parseInt(String(soldeRaw ?? "0"), 10);
    const libelle = String(map["libelle"] ?? "Compte Client Proxy").trim();

    if (!titulaire) {
      throw new Error('La colonne "titulaire" est obligatoire pour INSERT INTO comptes.');
    }
    if (!Number.isFinite(solde) || solde < 0) {
      throw new Error(`Valeur de "solde" invalide : ${String(soldeRaw)}`);
    }

    const idVal = map["id"] ? String(map["id"]) : undefined;
    const numeroVal =
      map["numero_compte"] ?? map["numerocompte"]
        ? String(map["numero_compte"] ?? map["numerocompte"])
        : undefined;
    const createdAtVal =
      map["created_at"] ?? map["createdat"]
        ? String(map["created_at"] ?? map["createdat"])
        : undefined;

    rows.push({
      ...(idVal ? { id: idVal } : {}),
      titulaire,
      ville,
      statut,
      solde,
      libelle,
      ...(numeroVal ? { numeroCompte: numeroVal } : {}),
      ...(createdAtVal ? { createdAt: createdAtVal } : {}),
    });
  }

  return { table, rows };
}
