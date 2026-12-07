<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use RuntimeException;
use SensitiveParameter;

/** Optional in-memory adapter. Raw keys are not interchangeable with OpenSSL PEM keys. */
final class PqCryptoKemProvider implements KemProvider
{
    public function __construct()
    {
        if (!extension_loaded('pqcrypto') || !class_exists(\PQCrypto\MLKem768::class)) {
            throw new RuntimeException('The optional pqcrypto extension is required');
        }
    }

    public function generateKeyPair(): array
    {
        [$private,$public]=\PQCrypto\MLKem768::generateKeypair();
        return ['privateKey'=>$this->checked($private->bytes(),64),'publicKey'=>$this->checked($public->bytes(),1184)];
    }

    public function encapsulate(string $publicKey): array
    {
        $key=\PQCrypto\MLKem768\EncapsulationKey::fromBytes($this->checked($publicKey,1184));
        [$secret,$ciphertext]=$key->encapsulate();
        return ['secret'=>$this->checked($secret,32),'ciphertext'=>$this->checked($ciphertext,1088)];
    }

    public function decapsulate(#[SensitiveParameter] string $privateKey,string $ciphertext): string
    {
        $key=\PQCrypto\MLKem768\DecapsulationKey::fromBytes($this->checked($privateKey,64));
        return $this->checked($key->decapsulate($this->checked($ciphertext,1088)),32);
    }

    private function checked(#[SensitiveParameter] string $value,int $length): string
    {
        if (strlen($value)!==$length) { throw new RuntimeException('Invalid ML-KEM key or output length'); }
        return $value;
    }
}
