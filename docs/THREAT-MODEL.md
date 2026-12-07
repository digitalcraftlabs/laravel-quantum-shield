# Threat model — experimental, not an audit

Assets: plaintext, private KEM and signing keys, master storage key, data keys, authenticated recipient keys and record context.

Trust boundaries: application process, database, local filesystem, OpenSSL executable, deployment configuration and recipient key provisioning.

| Threat | Existing mitigation | Remaining risk |
| --- | --- | --- |
| Database theft | AEAD, separate key ring | Application or key store compromise exposes data |
| Ciphertext modification | AEAD and strict version parsing | Replay and rollback are not prevented |
| Cross-record substitution | Caller-provided authenticated context | Application must ensure unique immutable context |
| Recipient key substitution | None in package | Authenticate keys externally |
| Local file exposure | Private workspace, encrypted key files | Crash remnants, root access, no secure erasure |
| Algorithm downgrade | Fixed algorithm and no fallback | Provider trust and interoperability remain unreviewed |
| Signing key misuse | Separate provider and domain framing | No key usage policy or sender trust infrastructure |
| Resource exhaustion | Envelope and signature bounds, process timeout | Application rate limits and concurrency limits needed |
| Quantum adversary | ML-KEM and ML-DSA via OpenSSL | No independent implementation or protocol audit |

Public-key encryption does not authenticate the sender. Compromise of a long-lived recipient private key can expose earlier ciphertext. No forward secrecy is claimed. No FIPS validation is claimed. BB84 simulation is not a security provider.

Release gates: independent review of protocol and parsing, validated test vectors, interoperability, external key management, backup/restore and migration tests, dependency review, and documented operational constraints.
