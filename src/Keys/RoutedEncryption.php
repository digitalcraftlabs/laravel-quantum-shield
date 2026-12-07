<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Keys;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use DigitalCraftLabs\QuantumShield\Providers\ProviderRegistry;
use RuntimeException;
use SensitiveParameter;

/** Explicit routing for existing v1 ML-KEM envelopes. Metadata is supplied by a trusted caller. */
final readonly class RoutedEncryption
{
    public function __construct(private ProviderRegistry $registry) {}

    public function encrypt(#[SensitiveParameter] string $plaintext,KeyDescriptor $descriptor,string $publicKey): string
    {
        return $this->manager($descriptor)->encrypt($plaintext,$publicKey);
    }

    public function decrypt(string $payload,KeyDescriptor $descriptor,#[SensitiveParameter] string $privateKey): string
    {
        return $this->manager($descriptor)->decrypt($payload,$privateKey);
    }

    private function manager(KeyDescriptor $descriptor): EncryptionManager
    {
        if ($descriptor->algorithm!=='ML-KEM-768') {
            throw new RuntimeException('Legacy envelope only supports ML-KEM-768');
        }
        $provider=$this->registry->resolve($descriptor->provider,$descriptor->algorithm,$descriptor->format);
        if (!$provider instanceof KemProvider) {
            throw new RuntimeException('Invalid encryption provider');
        }
        return new EncryptionManager($provider);
    }
}
