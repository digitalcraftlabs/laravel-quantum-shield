<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Contracts;

interface SignatureProvider
{
    /** @return array{publicKey:string,privateKey:string} */
    public function generateKeyPair(): array;
    public function sign(string $message,string $privateKey): string;
    public function verify(string $message,string $signature,string $publicKey): bool;
}
