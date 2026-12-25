# blind-db — Proxy SQL Chiffré Zero-Trust, Envelope Encryption & Base de Données Aveugle

**Requêtes SQL exactes, par mots-clés, par intervalles numériques (`WHERE solde > 500000`) et par dates UNIX (`WHERE created_at >= '2026-11-20'`) en quelques millisecondes sur des données chiffrées de bout en bout (`AES-256-GCM`), sans jamais exposer aucune clé au serveur cloud.**

> **Zéro simulation** : toute la cryptographie repose sur `node:crypto` (packages `@blind-db/crypto`, `@blind-db/pg`, `@blind-db/pg-proxy`) et `window.crypto.subtle` WebCrypto (interface React, parité binaire exacte). Le serveur cloud (`apps/server`) ne possède **aucune dépendance** vers `@blind-db/crypto`, ne stocke **aucune clé** (`0` KEK, `0` DEK), et bascule automatiquement sur **PostgreSQL 16 / Neon (`TEXT[]` + `GIN`)** dès que `DATABASE_URL` est défini (sinon repli automatique sur **SQLite natif Node 22**).

---

## Architecture complète (Phase 1 → Phase 3)

```text
┌──────────────────────────────────────────────────────────┐          ┌───────────────────────────────────────────────────────┐
│   ZONE DE CONFIANCE — CLIENT / SDK / WIRE PROXY TCP      │          │   ZONE NON FIABLE — SERVEUR CLOUD / NEON POSTGRES 16  │
│                                                          │          │       (Auto-switch DATABASE_URL -> PG16 / SQLite)       │
│  • Phase 1 : HKDF-SHA256, AES-256-GCM, HMAC Blind Index, │          │                                                       │
│              Filtre de Bloom 256b (4× HMAC), Dyadic 32b  │          │  Clés stockées : 0 (zéro KEK, zéro DEK)               │
│  • Phase 2 : Envelope KEK->DEK (LocalEnv | AWS KMS),     │  HTTPS / │  Texte clair   : 0 (dump SQL = 0 / N lisibles)        │
│              Padding 64o, AAD multi-tenant versionné,    │  pg wire │                                                       │
│              Dates UNIX dyadiques, Rotation v1 -> v2,    │ ───────► │  Table `encrypted_rows` / `comptes_blind` :           │
│              SDK déclaratif `@blind-db/pg` (GIN TEXT[])  │ ◄─────── │   • id, tenant_id, key_version (v1, v2...)            │
│  • Phase 3 : Proxy TCP Wire Protocol v3 (`:5433`) pour   │  Blobs   │   • ciphertext_b64 (multiples stricts de 64 octets)   │
│              `psql` & `pg`, Audit KMS & Scrubbing PII    │ chiffrés │   • iv_b64 (12o) / auth_tag_b64 (16o)                 │
│                                                          │          │   • blind_exact (JSONB + GIN) / blind_idx_*           │
│  Buffers de clés dérivées nettoyés via `zeroizeBuffer()` │          │   • bloom_hex (256 bits) / range_tokens (TEXT[] GIN)  │
└──────────────────────────────────────────────────────────┘          │   • Audit & KMS (`GET /api/audit`, scrubbing 0 PII)   │
                                                                      └───────────────────────────────────────────────────────┘
```

---

## Intégration SDK `@blind-db/pg` en 10 lignes

```ts
import { Pool } from "pg";
import { createBlindClient, LocalEnvKeyProvider } from "@blind-db/pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const blind = createBlindClient({ pool, keyProvider: new LocalEnvKeyProvider(), tenantId: "banque_a" });
const comptes = blind.defineBlindTable({
  name: "comptes_blind", exactFields: ["ville", "statut"], keywordFields: ["titulaire", "libelle"],
  rangeFields: { solde: "integer", createdAt: "date" },
});
await comptes.ensureTable(); // Crée la table + index GIN (range_tokens TEXT[] & blind_exact JSONB)
await comptes.insert({ titulaire: "Kouassi Jean-Baptiste", ville: "Abidjan", statut: "VIP", solde: 14_850_000, libelle: "Export Cacao", createdAt: "2026-11-22T10:00:00Z" });
const vipAbidjan = await comptes.findWhere({ exact: { ville: "Abidjan" }, range: { solde: { gt: 1_000_000 } } });
await comptes.rotateKeys({ batchSize: 100 }); // Rechiffrement progressif v1 -> v2 sans coupure !
```

---

## Connexion SQL transparente (`psql` / `pg` sur `localhost:5433`)

```bash
# 1. Démarrer le proxy TCP PostgreSQL Wire Protocol v3 (écoute sur PROXY_PORT=5433)
npm run proxy

# 2. Utiliser n'importe quel client SQL PostgreSQL standard :
psql -h localhost -p 5433 -d banque_a -c "INSERT INTO comptes (titulaire, ville, statut, solde, libelle) VALUES ('Kouassi Jean-Baptiste', 'Abidjan', 'VIP', 14850000, 'Export Cacao');"
psql -h localhost -p 5433 -d banque_a -c "SELECT * FROM comptes WHERE solde > 500000;"
```

Le proxy intercepte le SQL en clair, chiffre les données avant écriture amont, réécrit les `WHERE` en jetons opaques, vérifie l'AAD, déchiffre à la volée et renvoie de vrais paquets `RowDescription ('T')` + `DataRow ('D')` au client.

---

## Structure du monorepo

```text
blind-db/
├── LICENSE                         # Licence open-source MIT
├── .gitignore                      # Ignore node_modules, .env, *.db, *.sqlite*, dist, *.zip
├── .env.example                    # Variables documentées (DATABASE_URL Neon, MASTER_KEY, PORT, PROXY_PORT)
├── Dockerfile                      # Build multi-stage production (web + API + wire proxy)
├── docker-compose.yml              # PostgreSQL 16-alpine local (`docker compose up -d`)
├── render.yaml                     # Déploiement Render Blueprint prêt pour Neon PostgreSQL 16
├── fly.toml                        # Déploiement Fly.io prêt pour Neon (HTTP 4000 + TLS TCP 5433)
├── packages/
│   ├── crypto/                     # @blind-db/crypto (npm) : Envelope KEK->DEK, Padding 64o, HKDF, AES-GCM, Bloom, Dyadic
│   ├── pg-sdk/                     # @blind-db/pg (npm) : SDK déclaratif PostgreSQL 16 (GIN TEXT[] + rotateKeys)
│   └── pg-proxy/                   # @blind-db/pg-proxy (npm) : Proxy TCP PostgreSQL Wire Protocol v3
└── apps/
    ├── server/                     # @blind-db/server : API Express + PG16/SQLite + Audit KMS & Scrubbing PII + /api/health
    └── web/                        # @blind-db/web : Démo split-screen (Banque A / Clinique B, Rotation v1→v2, Audit & KMS)
```

---

## Démarrage rapide & Déploiement Cloud (Neon)

### 1. Local sans dépendance (SQLite natif Node 22)

```bash
cp .env.example .env
npm install
npm run dev
```

### 2. Local avec PostgreSQL 16 Docker

```bash
docker compose up -d
DATABASE_URL="postgresql://postgres:postgres@localhost:5432/blind_db" npm run dev
```

### 3. Production Cloud avec Neon PostgreSQL 16 (Render ou Fly.io)

1. Créez une base **PostgreSQL 16** sur [Neon](https://neon.tech) et récupérez votre `DATABASE_URL` (`?sslmode=require`).
2. Déployez via **Render** (`render.yaml` Blueprint) ou **Fly.io** (`fly launch` + `fly secrets set DATABASE_URL="..."`).
3. Vérifiez l'état complet (serveur, stockage PostgreSQL/SQLite, proxy TCP) sur `GET /api/health`.

### Tests, Typecheck & Benchmarks

```bash
npm test       # 23/23 tests (crypto, Envelope, padding 64o, @blind-db/pg, E2E pg.Client wire proxy, scrubbing PII)
npm run typecheck
npm run build
npm run bench  # Latences p50 / p95 réelles sur 1 000 et 10 000 lignes
```

---

## Benchmarks de latence réels (`p50` / `p95`, Node.js 22)

Mesures réelles issues de `npm run bench` (chiffrement `AES-256-GCM` + padding 64 octets + AAD multi-locataires + 2 Blind Indexes HMAC + Bloom 256 bits + 66 jetons dyadiques `solde` & `created_at`) :

### Jeu de 1 000 lignes chiffrées
*Chiffrement par ligne : **`p50 = 0.958 ms` · `p95 = 1.921 ms`** (total 1 000 lignes : `1.23 s`).*

| Requête SQL chiffrée *(1 000 lignes)* | Jetons client (`p50` / `p95`) | Filtrage GIN (`p50` / `p95`) | Déchiffrement GCM (`p50` / `p95`) | Total E2E (`p50` / `p95`) |
| --- | ---: | ---: | ---: | ---: |
| `ville = 'Abidjan' AND solde > 1000000` *(347 résultats)* | `0.42 ms` / `1.15 ms` | `0.21 ms` / `0.34 ms` | `6.25 ms` / `12.70 ms` | **`7.09 ms` / `14.14 ms`** |
| `created_at >= '2026-11-25'` *(140 résultats)* | `0.21 ms` / `0.39 ms` | `0.05 ms` / `0.17 ms` | `2.23 ms` / `4.56 ms` | **`2.50 ms` / `5.04 ms`** |
| `mot_cle = 'Kouassi'` *(120 résultats)* | `0.08 ms` / `0.19 ms` | `4.65 ms` / `10.13 ms` | `3.34 ms` / `4.44 ms` | **`8.06 ms` / `14.91 ms`** |

### Jeu de 10 000 lignes chiffrées
*Chiffrement par ligne : **`p50 = 0.903 ms` · `p95 = 1.271 ms`** (total 10 000 lignes : `11.14 s`).*

| Requête SQL chiffrée *(10 000 lignes)* | Jetons client (`p50` / `p95`) | Filtrage GIN (`p50` / `p95`) | Déchiffrement GCM (`p50` / `p95`) | Total E2E (`p50` / `p95`) |
| --- | ---: | ---: | ---: | ---: |
| `ville = 'Abidjan' AND solde > 1000000` *(3 488 résultats)* | `0.42 ms` / `0.66 ms` | `0.97 ms` / `7.37 ms` | `60.43 ms` / `75.63 ms` | **`63.86 ms` / `76.95 ms`** |
| `created_at >= '2026-11-25'` *(1 428 résultats)* | `0.31 ms` / `0.38 ms` | `0.19 ms` / `0.23 ms` | `19.61 ms` / `35.73 ms` | **`20.17 ms` / `36.22 ms`** |
| `mot_cle = 'Kouassi'` *(1 200 résultats)* | `0.13 ms` / `0.17 ms` | `45.86 ms` / `48.58 ms` | `31.81 ms` / `37.07 ms` | **`77.15 ms` / `83.72 ms`** |

---

## Modèle de menace & limites (Transparence cryptographique)

### Garanties mathématiques
- **Vol complet de la base / Snapshot Neon / Dump SQL (`GET /api/raw-dump`)** : `0 / N` enregistrements lisibles, `0` clé sur le serveur, et ciphertexts paddés par **blocs de 64 octets** (masquage de taille).
- **Isolation multi-locataires & anti-downgrade** : chaque ligne est authentifiée par `AAD = table:rowId:tenantId:keyVersion`. Une ligne d'un autre locataire (`Clinique B`) ou rétrogradée de `v2 -> v1` est immédiatement rejetée (`BlindDecryptionError` + événement `CROSS_TENANT_BLOCKED`).
- **Envelope Encryption (`KEK -> DEK`) & Rotation sans coupure** : les DEK versionnées sont enveloppées via `KeyProvider` (`LocalEnvKeyProvider` ou `AwsKmsKeyProvider`) et les buffers dérivés sont écrasés à zéro (`zeroizeBuffer`). Pendant une rotation `v1 -> v2`, les requêtes interrogent `v1` et `v2` simultanément sans aucune coupure.
- **Audit KMS sans fuite PII** : le moteur [`KmsAuditEngine`](apps/server/src/audit.ts) applique un filtre de scrubbing systématique garantissant `0` nom, ville, solde ou clé dans les logs d'audit et exports JSON.

### Fuites résiduelles SSE & contre-mesures en production
1. **Fréquence d'égalité (*Deterministic Frequency Leakage*)** sur les Blind Indexes exacts : atténuable via *dummy padding* ou *salted buckets*.
2. **Recouvrement de préfixes dyadiques (*Range Token Overlap*)** : atténuable par quantification par paliers métiers avant indexation.
3. **Motifs d'accès (*Access Pattern & Volume Leakage*)** : atténuable par requêtes par lots, padding de volume retourné et rotation périodique via `rotateKeys()`.

---

## Licence

MIT — voir [LICENSE](./LICENSE).
