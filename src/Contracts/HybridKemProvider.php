<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Contracts;

/** X-Wing only. Deliberately incompatible with the ML-KEM-768 provider contract. */
interface HybridKemProvider
{
    /** @return array{publicKey:string,privateKey:string} */
    public function generateKeyPair(): array;
    /** @return array{ciphertext:string,secret:string} */
    public function encapsulate(string $publicKey): array;
    public function decapsulate(string $privateKey,string $ciphertext): string;
}
