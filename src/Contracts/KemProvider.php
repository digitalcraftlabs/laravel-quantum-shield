<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Contracts;

interface KemProvider
{
    /** @return array{publicKey:string,privateKey:string} Binary keys. */
    public function generateKeyPair(): array;
    /** @return array{ciphertext:string,secret:string} Binary values. */
    public function encapsulate(string $publicKey): array;
    public function decapsulate(string $privateKey, string $ciphertext): string;
}
