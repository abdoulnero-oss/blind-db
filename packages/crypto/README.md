# @blind-db/crypto

Zero-Trust client-side cryptographic engine for Node.js 22 (`node:crypto`) and browsers (`@blind-db/crypto/browser`, WebCrypto bit-for-bit parity).

- **Envelope Encryption (`KEK -> DEK`)**: `KeyProvider`, `LocalEnvKeyProvider`, `AwsKmsKeyProvider`, `TenantEnvelopeKeyring`, `zeroizeBuffer`.
- **Length-hiding Padding**: 64-byte block padding before `AES-256-GCM`.
- **Multi-Tenant Versioned AAD**: `table:rowId:tenantId:keyVersion`.
- **Searchable Symmetric Encryption (SSE)**: HMAC-SHA256 Blind Indexes, 256-bit 4-HMAC Encrypted Bloom Filters, and 32-bit Dyadic Range Tokens (integers & UNIX timestamps).

License: MIT.
