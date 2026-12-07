# Explicit provider routing

ProviderRegistry registers explicitly trusted provider instances with a unique ID, algorithm and key-format identifier. It never silently replaces a provider, converts keys, or falls back. Capability listings describe registered instances, not verified cryptographic compliance.

KeyDescriptor identifies the expected key ID, provider, algorithm and encoding. Store descriptors in authenticated, trusted application metadata. They are not embedded into existing ciphertext or automatically authenticated by the v1 envelope. RoutedEncryption is an optional low-level routing layer; the existing EnvelopeManager, key ring and Eloquent cast remain unchanged.

```php
$registry = new \DigitalCraftLabs\QuantumShield\Providers\ProviderRegistry();
$registry->register('openssl', 'ML-KEM-768', 'pem-v1', $opensslProvider);
$descriptor = new \DigitalCraftLabs\QuantumShield\Keys\KeyDescriptor('v1', 'openssl', 'ML-KEM-768', 'pem-v1');
$manager = new \DigitalCraftLabs\QuantumShield\Keys\RoutedEncryption($registry);
```

Existing v1 ciphertext is byte-compatible with RoutedEncryption using the original provider and recipient keys. This is format compatibility, not cross-backend interoperability. Do not select descriptors from untrusted request data. Key IDs are application metadata, not cryptographic sender authentication.

X-Wing remains a separate KEM contract. No custom hybrid envelope is shipped. A reviewed interoperable application protocol, authenticated algorithm metadata, durable descriptor storage, migration, known-answer vectors and actual native backend testing remain release gates.
