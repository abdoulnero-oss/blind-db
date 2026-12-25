# @blind-db/pg-proxy

Transparent TCP PostgreSQL Wire Protocol v3 Proxy for Zero-Trust encrypted SQL (`psql` & `pg`).

```bash
DATABASE_URL="postgresql://..." PROXY_PORT=5433 npx @blind-db/pg-proxy
psql -h 127.0.0.1 -p 5433 -d banque_a -c "SELECT * FROM comptes WHERE solde > 500000;"
```

Intercepts `INSERT` and `SELECT` on encrypted tables, performs Envelope Encryption + 64-byte padding + Blind Indexes + Bloom + Dyadic Range Tokens transparently, and streams real PostgreSQL `DataRow` packets back to the client.

License: MIT.
