# Experimental OpenSSL provider

Requires Linux, proc_open and OpenSSL 3.5+ with ML-KEM enabled. Run the integration tests with docker compose run --build --rm test.

In your application service provider register:

```php
$this->app->singleton(
    \DigitalCraftLabs\QuantumShield\Contracts\KemProvider::class,
    fn () => new \DigitalCraftLabs\QuantumShield\Providers\OpenSslKemProvider('/usr/bin/openssl')
);
```

Keys are PEM strings. Ciphertexts and secrets are binary. The CLI provider is opt-in and creates private temporary directories. File deletion does not guarantee secure erasure; use an isolated RAM-backed temporary filesystem for experiments. Process overhead, secret material in process memory, crash remnants, provider configuration, algorithm validation and platform compatibility require independent review. This is not a production key store or a FIPS-validated package. No automatic fallback is provided.
