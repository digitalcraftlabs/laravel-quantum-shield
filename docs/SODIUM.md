# Experimental Sodium KEM adapters

Requires PHP 8.6 with libsodium >= 1.0.22 and the corresponding functions enabled. The adapter checks runtime capabilities, never falls back automatically, and uses no subprocesses or temporary files.

SodiumKemProvider implements the existing ML-KEM-768 contract (1184-byte public key, 2400-byte expanded secret key, 1088-byte ciphertext). It can be manually bound in Laravel. Keys are not interchangeable with OpenSSL PEM or pqcrypto seed formats.

SodiumXWingProvider implements a deliberately separate HybridKemProvider contract (1216-byte public key, 32-byte secret key, 1120-byte ciphertext). It exposes encapsulation and decapsulation only; no application-level hybrid encryption envelope is shipped. Do not feed X-Wing output into the existing ML-KEM envelope. Use a reviewed protocol and authenticate public keys externally.

Run QUANTUM_SHIELD_REQUIRE_SODIUM=1 vendor/bin/phpunit tests/SodiumProviderTest.php in a supported environment. Without the flag and APIs, tests verify fail-closed behavior only.

References:
- https://raw.githubusercontent.com/php/php-src/php-8.6.0/ext/sodium/libsodium.stub.php
- https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation
