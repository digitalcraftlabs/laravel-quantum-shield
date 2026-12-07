# Experimental envelope and rotation

Bind a trusted implementation of KeyRing in the application container. The included InMemoryKeyRing is ephemeral and intended for tests only. It does not authenticate imported keys or provide durable storage. The operator must authenticate recipient keys, protect private keys, and authorize use.

EnvelopeManager encrypts each payload with a random AES-256 data key and wraps that key with the existing experimental ML-KEM envelope. The outer AEAD authenticates the version, recipient key ID, wrapped key, nonce, and caller-supplied context. Context should identify the intended tenant, record and field; it is not secret and must be reproduced at decryption.

Activate a new key ID for writes, retain old keys for authorized reads, and call rotate(payload, context) to fully authenticate and re-encrypt each record. Persist atomically using compare-and-swap or transactions. Never remove old keys until migration and backup restoration have been verified.

For the local file key ring, `php artisan quantum-shield:key:list` displays stored key IDs and identifies the key active for new writes. It reports identifiers and status only; it does not export or print key material. The inventory is an operator convenience, not authenticated provider metadata or proof that records have been migrated.

## Batch data rotation

The package provides `quantum-shield:data:rotate` for an Eloquent model attribute that uses `QuantumEncrypted`. First run a dry run to decrypt and validate every selected value without writing:

```sh
php artisan quantum-shield:data:rotate 'App\\Models\\PrivateRecord' secret --dry-run
```

Then run the same command without `--dry-run`. Each batch is processed in a database transaction with `lockForUpdate`; a failed row rolls back its current batch. The command re-encrypts only values whose authenticated envelope key ID differs from the active key. It prints a primary-key checkpoint after each committed batch. Resume by supplying that value with `--after-id=...`.

The command prints a URL-encoded `--after-id` value after each committed batch. Record the last one and pass it unchanged when resuming. The checkpoint is for an operator; it is not stored durably by the package. Use a database/driver with effective row-level locking or pause concurrent writes to the selected records during migration. The command respects Eloquent global scopes. Confirm the model, scopes, connection, table, column, backups, and restore procedure before a production migration. A dry run validates that selected rows decrypt, but does not guarantee that the later write phase will complete.

This is not a standardized wire format, a production KMS, sender authentication, or replay protection. Rotation currently decrypts and re-encrypts the full payload; it is not a metadata-only rewrap. Best-effort memory clearing is not guaranteed in PHP. Maximum plaintext size: 16 MiB.

Production adapters for external key management and independent security review remain required.
