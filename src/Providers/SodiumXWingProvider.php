<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\HybridKemProvider;
use RuntimeException;
use SensitiveParameter;

/** Optional PHP 8.6 / libsodium 1.0.22+ backend. */
final class SodiumXWingProvider implements HybridKemProvider
{
    public function __construct()
    {
        foreach (['keypair','publickey','secretkey','enc','dec'] as $suffix) {
            if (!function_exists('sodium_crypto_kem_'.$suffix)) {
                throw new RuntimeException('Required Sodium KEM API unavailable');
            }
        }
    }

    public function generateKeyPair(): array
    {
        $pair=sodium_crypto_kem_keypair();
        return [
            'publicKey'=>$this->checked(sodium_crypto_kem_publickey($pair),1216),
            'privateKey'=>$this->checked(sodium_crypto_kem_secretkey($pair),32),
        ];
    }

    public function encapsulate(string $publicKey): array
    {
        [$ciphertext,$secret]=sodium_crypto_kem_enc($this->checked($publicKey,1216));
        return ['ciphertext'=>$this->checked($ciphertext,1120),'secret'=>$this->checked($secret,32)];
    }

    public function decapsulate(#[SensitiveParameter] string $privateKey,string $ciphertext): string
    {
        return $this->checked(sodium_crypto_kem_dec($this->checked($ciphertext,1120),$this->checked($privateKey,32)),32);
    }

    private function checked(#[SensitiveParameter] string $value,int $length): string
    {
        if (strlen($value)!==$length) { throw new RuntimeException('Invalid KEM input or output length'); }
        return $value;
    }
}
