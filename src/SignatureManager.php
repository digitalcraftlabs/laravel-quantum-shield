<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield;

use DigitalCraftLabs\QuantumShield\Contracts\SignatureProvider;
use RuntimeException;
use SensitiveParameter;

/** Context-bound application signatures, not a document signature standard. */
final class SignatureManager
{
    private const DOMAIN = "digitalcraftlabs/quantum-shield/signature/v1/ml-dsa-65\0";
    public function __construct(private readonly SignatureProvider $provider) {}
    public function generateKeyPair(): array { return $this->provider->generateKeyPair(); }

    public function sign(#[SensitiveParameter] string $message,#[SensitiveParameter] string $privateKey,string $context): string
    {
        return $this->provider->sign($this->frame($message,$context),$privateKey);
    }

    public function verify(#[SensitiveParameter] string $message,string $signature,string $publicKey,string $context): bool
    {
        return $this->provider->verify($this->frame($message,$context),$signature,$publicKey);
    }

    private function frame(#[SensitiveParameter] string $message,string $context): string
    {
        if ($context==='' || strlen($context)>4096 || strlen($message)>8380000) {
            throw new RuntimeException('Invalid signature context or message length');
        }
        return self::DOMAIN.pack('N',strlen($context)).$context.$message;
    }
}
