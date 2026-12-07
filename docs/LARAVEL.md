# Laravel integration (experimental)

Publish configuration with php artisan vendor:publish --tag=quantum-shield-config.

Opt in explicitly:

```dotenv
QUANTUM_SHIELD_PROVIDER=openssl-cli
QUANTUM_SHIELD_KEY_STORE=file
QUANTUM_SHIELD_OPENSSL=/usr/bin/openssl
QUANTUM_SHIELD_KEY_DIRECTORY=/absolute/private/quantum-shield
QUANTUM_SHIELD_MASTER_KEY=base64:REPLACE_WITH_SEPARATE_RANDOM_32_BYTE_KEY
```

Provision the master key through a trusted secret manager, not source control. Do not reuse APP_KEY. Laravel config caching can persist the master secret to disk; protect caches and process memory or supply a custom key-ring binding. Create the directory with mode 0700 owned by the application account, outside the web root, on a trusted local POSIX filesystem. Back up the directory and master key separately, and test recovery.

```sh
php artisan quantum-shield:key:generate v1 --activate
php artisan quantum-shield:key:generate v2
php artisan quantum-shield:key:activate v2
```

Activation affects new writes only. Existing ciphertext remains under its original key. No automatic migration or deletion occurs.

Use QuantumEncrypted on string attributes with a stable unique immutable context column (e.g. a UUID assigned before setting encrypted fields). Use a sufficiently large text column. Never change context or table names without a migration. Bind context to tenant and record when applicable. Hide encrypted attributes from model serialization to prevent accidental plaintext exposure. Bulk updates and raw queries bypass casts; authorization remains the application responsibility.

```php
protected function casts(): array
{
    return ['medical_data' => \DigitalCraftLabs\QuantumShield\Casts\QuantumEncrypted::class];
}
protected $hidden = ['medical_data'];
```

The default context attribute is encryption_context; assign it before the encrypted attribute. A different attribute can be selected using Laravel cast arguments.

The local store encrypts private keys and metadata using AES-256-GCM. It is not a hardened KMS: trusted filesystem ownership, master key protection, backup recovery, rollback prevention and crash durability require operational controls. Atomic rename does not guarantee directory metadata durability after power loss. Do not share the store over network filesystems. This package remains unaudited.
