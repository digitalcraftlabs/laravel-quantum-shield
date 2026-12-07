<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Storage;

use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use RuntimeException;
use SensitiveParameter;

/** Ephemeral reference implementation for tests and experiments, not persistent storage. */
final class InMemoryKeyRing implements KeyRing
{
    private array $keys = [];
    private ?string $active = null;

    public function add(string $id, string $publicKey, #[SensitiveParameter] string $privateKey): void
    {
        if (!preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/', $id) || isset($this->keys[$id]) || $publicKey === '' || $privateKey === '') {
            throw new RuntimeException('Invalid or duplicate key');
        }
        $this->keys[$id] = [$publicKey, $privateKey];
    }

    public function activate(string $id): void
    {
        $this->publicKey($id);
        $this->active = $id;
    }

    public function activeId(): string
    {
        return $this->active ?? throw new RuntimeException('No active key');
    }

    public function publicKey(string $id): string
    {
        return $this->keys[$id][0] ?? throw new RuntimeException('Unknown key');
    }

    public function privateKey(string $id): string
    {
        return $this->keys[$id][1] ?? throw new RuntimeException('Unknown key');
    }

    public function __debugInfo(): array
    {
        return ['active'=>$this->active, 'keyIds'=>array_keys($this->keys)];
    }

    public function __serialize(): array
    {
        throw new RuntimeException('Key ring serialization is forbidden');
    }
}
