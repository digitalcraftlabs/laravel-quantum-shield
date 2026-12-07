# Cryptographic validation

The committed public test fixtures are selected from NIST ACVP-Server internalProjection.json at revision c719d09ba78c58c8a2083f0967c23fafb2e088bc. ML-KEM-768 group 2 cases 26–28 exercise decapsulation against independently supplied expected shared secrets. ML-DSA-65 group 3 cases 32, 40, 44 exercise pure external signature verification, including nonempty native FIPS context strings and a negative case. All fixture keys are public test material, never production keys.

Sources:
- https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
- https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json

Run docker compose run --build --rm test to execute OpenSSL reference tests. Optional Sodium tests use the same ML-KEM vectors. RustCrypto interoperability tests require both pqcrypto and OpenSSL. Skipped tests are not successful native validation. The tests cover selected operations only, not deterministic key generation, encapsulation, signature generation, all rejection cases or ACVP certification.

The DER helpers are test-only encoders for RFC 9935 and RFC 9881 key formats. Native ML-DSA context is distinct from the existing SignatureManager application framing; the existing signature API continues to use empty native context.
