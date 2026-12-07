# Laravel Quantum Shield

A crypto-agile Laravel package by DigitalCraftLabs.

**Experimental development preview. Not production-ready.**

## Development

```sh
composer install
composer test
```

PHP 8.3+, OpenSSL extension and Laravel 12/13 support are targeted. Bind an independently reviewed ML-KEM-768 implementation of `DigitalCraftLabs\QuantumShield\Contracts\KemProvider` in your Laravel service provider before resolving `EncryptionManager`. No native KEM backend ships in this preview; the service fails closed when none is configured. The envelope is experimental and not a standardized protocol. Public key authentication is the application's responsibility.

The standalone `DigitalCraftLabs\QuantumShield\Simulation\BB84` class returns educational statistics only, never key material.

See [roadmap](docs/ROADMAP.md) and [security policy](SECURITY.md).
