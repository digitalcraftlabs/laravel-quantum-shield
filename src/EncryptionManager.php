<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use RuntimeException;
use SensitiveParameter;

final class EncryptionManager
{
    private const DOMAIN = 'digitalcraftlabs/quantum-shield/v1/ml-kem-768/aes-256-gcm';
    public function __construct(private readonly KemProvider $kem) {}

    /** Experimental binary envelope, not an interoperable standard. */
    public function encrypt(#[SensitiveParameter] string $message, string $publicKey): string
    {
        $result = $this->kem->encapsulate($publicKey);
        $ct = $result['ciphertext'];
        if (strlen($ct) !== 1088 || strlen($result['secret']) !== 32) {
            throw new RuntimeException('Invalid KEM result');
        }
        $nonce = random_bytes(12);
        $header = "\x01".$ct.$nonce;
        $key = hash_hkdf('sha256', $result['secret'], 32, self::DOMAIN, hash('sha256', $header, true));
        $tag = '';
        $encrypted = openssl_encrypt($message, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, self::DOMAIN.$header, 16);
        if ($encrypted === false || strlen($tag) !== 16) {
            throw new RuntimeException('Encryption failed');
        }
        return $header.$tag.$encrypted;
    }

    public function decrypt(string $payload, #[SensitiveParameter] string $privateKey): string
    {
        if (strlen($payload) < 1117 || $payload[0] !== "\x01") {
            throw new RuntimeException('Invalid envelope');
        }
        $header = substr($payload, 0, 1101);
        $ct = substr($payload, 1, 1088);
        $nonce = substr($payload, 1089, 12);
        try {
            $secret = $this->kem->decapsulate($privateKey, $ct);
            if (strlen($secret) !== 32) {
                throw new RuntimeException('Invalid secret');
            }
            $key = hash_hkdf('sha256', $secret, 32, self::DOMAIN, hash('sha256', $header, true));
            $message = openssl_decrypt(substr($payload, 1117), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, substr($payload, 1101, 16), self::DOMAIN.$header);
            if ($message === false) {
                throw new RuntimeException('Authentication failed');
            }
            return $message;
        } catch (\Throwable) {
            throw new RuntimeException('Decryption failed');
        }
    }
}
