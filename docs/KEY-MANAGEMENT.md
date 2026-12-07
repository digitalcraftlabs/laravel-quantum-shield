# Experimental envelope and rotation

Bind a trusted implementation of KeyRing in the application container. The included InMemoryKeyRing is ephemeral and intended for tests only. It does not authenticate imported keys or provide durable storage. The operator must authenticate recipient keys, protect private keys, and authorize use.

EnvelopeManager encrypts each payload with a random AES-256 data key and wraps that key with the existing experimental ML-KEM envelope. The outer AEAD authenticates the version, recipient key ID, wrapped key, nonce, and caller-supplied context. Context should identify the intended tenant, record and field; it is not secret and must be reproduced at decryption.

Activate a new key ID for writes, retain old keys for authorized reads, and call rotate(payload, context) to fully authenticate and re-encrypt each record. Persist atomically using compare-and-swap or transactions. Never remove old keys until migration and backup restoration have been verified.

For the local file key ring, `php artisan quantum-shield:key:list` displays stored key IDs and identifies the key active for new writes. It reports identifiers and status only; it does not export or print key material. The inventory is an operator convenience, not authenticated provider metadata or proof that records have been migrated.

This is not a standardized wire format, a production KMS, sender authentication, or replay protection. Rotation currently decrypts and re-encrypts the full payload; it is not a metadata-only rewrap. Best-effort memory clearing is not guaranteed in PHP. Maximum plaintext size: 16 MiB.

Production adapters for external key management and independent security review remain required.
