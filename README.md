# Laravel Quantum Shield

A crypto-agile Laravel package by DigitalCraftLabs.

**Experimental development preview. Not production-ready.**

## Development

```sh
composer install
composer test
docker compose run --build --rm test
```

PHP 8.3+, OpenSSL extension and Laravel 12/13 support are targeted. The opt-in [OpenSSL CLI provider](docs/OPENSSL.md) uses ML-KEM-768 with OpenSSL 3.5+. The Laravel service fails closed when no KEM provider is configured. The envelope is experimental and not a standardized protocol. Public key authentication is the application's responsibility.

The standalone `DigitalCraftLabs\QuantumShield\Simulation\BB84` class returns educational statistics only, never key material.

See [roadmap](docs/ROADMAP.md) and [security policy](SECURITY.md).
