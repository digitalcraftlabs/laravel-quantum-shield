# Roadmap

- [x] Package foundation, ML-KEM and experimental authenticated envelope
- [x] Native OpenSSL round-trip CI and isolated BB84 simulator
- [x] Key ring, encrypted local storage and full re-encryption rotation
- [x] Laravel configuration, Artisan commands and string cast
- [x] ML-DSA-65 signature provider and context-bound manager
- [x] Hybrid TLS guidance
- [x] Laravel integration tests, mutation cases, threat model and benchmark runner
- [x] Optional RustCrypto and Sodium adapters (native execution not yet verified)
- [x] Explicit provider registry and legacy-compatible routing layer
- [ ] Verify new CI, optional backend execution and collect benchmark results
- [x] Selected NIST reference-vector checks for ML-KEM and ML-DSA (not a FIPS certification)
- [x] Read-only key inventory and batch-transactional Eloquent data rotation with dry-run and operator checkpoints
- [ ] Durable migration checkpoints, authenticated provider metadata, external KMS and end-to-end migration recovery
- [ ] Reviewed application-level hybrid protocol and cross-provider interoperability
- [ ] Coverage-guided fuzzing and independent security audit

No production release until all security gates pass.
