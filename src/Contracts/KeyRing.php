<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Contracts;

interface KeyRing
{
    /** Return an authenticated public key identifier for new writes. */
    public function activeId(): string;
    public function publicKey(string $id): string;
    public function privateKey(string $id): string;
}
