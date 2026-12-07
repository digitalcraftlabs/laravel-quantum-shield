<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\HybridKemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\SignatureProvider;
use RuntimeException;

/** Explicit allowlist. No fallback or automatic key conversion. */
final class ProviderRegistry
{
    private array $entries = [];

    public function register(string $id, string $algorithm, string $keyFormat, KemProvider|HybridKemProvider|SignatureProvider $provider): void
    {
        foreach ([$id,$keyFormat] as $token) {
            if (!preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $token)) {
                throw new RuntimeException('Invalid provider metadata');
            }
        }
        if (isset($this->entries[$id])) {
            throw new RuntimeException('Duplicate provider');
        }
        $valid = match ($algorithm) {
            'ML-KEM-768' => $provider instanceof KemProvider && !($provider instanceof HybridKemProvider),
            'X-Wing' => $provider instanceof HybridKemProvider && !($provider instanceof KemProvider),
            'ML-DSA-65' => $provider instanceof SignatureProvider,
            default => false,
        };
        if (!$valid) {
            throw new RuntimeException('Provider algorithm mismatch');
        }
        $this->entries[$id] = ['algorithm'=>$algorithm,'format'=>$keyFormat,'provider'=>$provider];
    }

    public function resolve(string $id,string $algorithm,string $keyFormat): KemProvider|HybridKemProvider|SignatureProvider
    {
        $entry=$this->entries[$id]??null;
        if ($entry===null || $entry['algorithm']!==$algorithm || $entry['format']!==$keyFormat) {
            throw new RuntimeException('No matching provider; fallback forbidden');
        }
        return $entry['provider'];
    }

    public function capabilities(): array
    {
        $result=[];
        foreach ($this->entries as $id=>$entry) {
            $result[$id]=['algorithm'=>$entry['algorithm'],'keyFormat'=>$entry['format']];
        }
        return $result;
    }
}
