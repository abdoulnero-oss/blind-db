# @blind-db/pg

Declarative Zero-Trust PostgreSQL 16 SDK built on `@blind-db/crypto` and `pg`.

```ts
import { Pool } from "pg";
import { createBlindClient, LocalEnvKeyProvider } from "@blind-db/pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const blind = createBlindClient({ pool, keyProvider: new LocalEnvKeyProvider(), tenantId: "banque_a" });
const comptes = blind.defineBlindTable({
  name: "comptes_blind",
  exactFields: ["ville", "statut"],
  keywordFields: ["titulaire", "libelle"],
  rangeFields: { solde: "integer", createdAt: "date" },
});
await comptes.ensureTable();
await comptes.insert({ titulaire: "Kouassi", ville: "Abidjan", statut: "VIP", solde: 14_850_000, libelle: "Export", createdAt: "2026-11-22T10:00:00Z" });
const hits = await comptes.findWhere({ exact: { ville: "Abidjan" }, range: { solde: { gt: 1_000_000 } } });
await comptes.rotateKeys({ batchSize: 100 });
```

License: MIT.
