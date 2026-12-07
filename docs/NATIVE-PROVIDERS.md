# Optional in-memory provider experiments

The pqcrypto extension (https://github.com/paragonie/ext-pqcrypto) exposes RustCrypto ML-KEM and ML-DSA primitives. Experimental adapters use its documented key objects, raw public keys and private seeds. No subprocesses or temporary files are created by these adapters. The extension must be installed separately from a reviewed, pinned upstream revision. The adapter is not yet verified against an installed extension; the default CI only exercises missing-extension failure.

Run QUANTUM_SHIELD_REQUIRE_PQCRYPTO=1 vendor/bin/phpunit tests/PqCryptoProviderTest.php on an environment with the extension. Never interpret a missing-extension test as a cryptographic integration pass.

Opt in by manually binding PqCryptoKemProvider to KemProvider, or instantiate PqCryptoSignatureProvider. Do not switch a populated OpenSSL PEM key ring to a raw-key backend: migrate keys and ciphertext explicitly. No automatic fallback or new hybrid envelope is introduced.

PHP 8.6 also introduces Sodium ML-KEM-768 and X-Wing APIs with libsodium 1.0.22 or newer. Evaluate that backend separately after verifying runtime API and interoperability. The existing envelope hardcodes ML-KEM-768 ciphertext lengths and must not accept X-Wing as if it were ML-KEM.

All experimental providers require known-answer tests, independent review and comparative measurements before production use.
