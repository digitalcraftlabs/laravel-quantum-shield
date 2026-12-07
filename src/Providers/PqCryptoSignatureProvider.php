<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\SignatureProvider;
use RuntimeException;
use SensitiveParameter;

/** Optional in-memory ML-DSA-65 adapter. Keys use raw extension-specific encoding. */
final class PqCryptoSignatureProvider implements SignatureProvider
{
    public function __construct()
    {
        if (!extension_loaded('pqcrypto') || !class_exists(\PQCrypto\MLDSA65::class)) {
            throw new RuntimeException('The optional pqcrypto extension is required');
        }
    }

    public function generateKeyPair(): array
    {
        [$private,$public]=\PQCrypto\MLDSA65::generateKeypair();
        return ['privateKey'=>$this->checked($private->bytes(),32),'publicKey'=>$this->checked($public->bytes(),1952)];
    }

    public function sign(#[SensitiveParameter] string $message,#[SensitiveParameter] string $privateKey): string
    {
        if (strlen($message)>8388608) { throw new RuntimeException('Message too large'); }
        $key=\PQCrypto\MLDSA65\SigningKey::fromBytes($this->checked($privateKey,32));
        return $this->checked($key->sign($message),3309);
    }

    public function verify(#[SensitiveParameter] string $message,string $signature,string $publicKey): bool
    {
        if (strlen($message)>8388608 || strlen($signature)!==3309) { return false; }
        $key=\PQCrypto\MLDSA65\VerifyingKey::fromBytes($this->checked($publicKey,1952));
        return $key->verify($signature,$message);
    }

    private function checked(#[SensitiveParameter] string $value,int $length): string
    {
        if (strlen($value)!==$length) { throw new RuntimeException('Invalid ML-DSA key or output length'); }
        return $value;
    }
}
