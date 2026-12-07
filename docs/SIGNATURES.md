# ML-DSA-65 signatures

The experimental OpenSslSignatureProvider uses OpenSSL 3.5+ pure ML-DSA-65, with algorithm-specific public key validation. SignatureManager adds a versioned domain and a length-prefixed required application context. This framing is application-specific; it is not a PDF, CMS or legal qualified signature format.

```php
$manager = new \DigitalCraftLabs\QuantumShield\SignatureManager(
    new \DigitalCraftLabs\QuantumShield\Providers\OpenSslSignatureProvider()
);
$keys = $manager->generateKeyPair();
$signature = $manager->sign('document', $keys['privateKey'], 'document:v1');
$valid = $manager->verify('document', $signature, $keys['publicKey'], 'document:v1');
```

Use dedicated signing keys, not KEM keys. Authenticate verification keys externally and define a replay policy. Signatures are binary; use base64 for text transport. A false result means verification did not succeed, including some backend errors. Other backend failures throw. Never treat errors as success. The CLI writes messages and keys to a private temporary directory; use an isolated RAM-backed filesystem for experiments. No guaranteed secure erasure or production key lifecycle is provided.

Reference: https://docs.openssl.org/3.5/man1/openssl-pkeyutl/
