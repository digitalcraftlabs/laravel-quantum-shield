<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield;

use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use RuntimeException;
use SensitiveParameter;

/** Experimental envelope format v1. One random data key per payload. */
final class EnvelopeManager
{
    private const DOMAIN = "digitalcraftlabs/quantum-shield/envelope/v1\0";
    private const WRAPPED_LENGTH = 1149;
    private const MAX_DATA = 16777216;
    public function __construct(private readonly EncryptionManager $encryption, private readonly KeyRing $keys) {}

    public function encrypt(#[SensitiveParameter] string $plaintext, string $context = ''): string
    {
        $this->validateContext($context);
        if (strlen($plaintext)>self::MAX_DATA) {
            throw new RuntimeException('Payload too large');
        }
        $id = $this->keys->activeId();
        $dek = random_bytes(32);
        try {
            $wrapped = $this->encryption->encrypt($dek, $this->keys->publicKey($id));
            $nonce = random_bytes(12);
            $header = $this->header($id, $wrapped, $nonce);
            $tag = '';
            $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $dek, OPENSSL_RAW_DATA, $nonce, $tag, $this->aad($header,$context), 16);
            if ($cipher === false || strlen($tag)!==16) {
                throw new RuntimeException('Envelope encryption failed');
            }
            return $header.$tag.$cipher;
        } finally {
            if (function_exists('sodium_memzero')) {
                sodium_memzero($dek);
            }
        }
    }

    public function decrypt(string $payload, string $context = ''): string
    {
        $this->validateContext($context);
        try {
            [$id,$wrapped,$nonce,$header,$tag,$cipher] = $this->parse($payload);
            $dek = $this->encryption->decrypt($wrapped, $this->keys->privateKey($id));
            if (strlen($dek)!==32) {
                throw new RuntimeException('Invalid data key');
            }
            try {
                $plaintext = openssl_decrypt($cipher,'aes-256-gcm',$dek,OPENSSL_RAW_DATA,$nonce,$tag,$this->aad($header,$context));
                if ($plaintext===false) {
                    throw new RuntimeException('Authentication failed');
                }
                return $plaintext;
            } finally {
                if (function_exists('sodium_memzero')) {
                    sodium_memzero($dek);
                }
            }
        } catch (\Throwable) {
            throw new RuntimeException('Envelope decryption failed');
        }
    }

    /** Read the envelope's untrusted key ID. Authenticate the payload with decrypt() before relying on it. */
    public function keyId(string $payload): string
    {
        return $this->parse($payload)[0];
    }

    /** Authenticate and fully re-encrypt with a fresh data key under the active recipient key. */
    public function rotate(string $payload, string $context = ''): string
    {
        return $this->encrypt($this->decrypt($payload,$context),$context);
    }

    private function header(string $id, string $wrapped, string $nonce): string
    {
        if (!preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/',$id) || strlen($wrapped)!==self::WRAPPED_LENGTH || strlen($nonce)!==12) {
            throw new RuntimeException('Invalid envelope metadata');
        }
        return "QS\x01".chr(strlen($id)).$id.$wrapped.$nonce;
    }

    private function parse(string $payload): array
    {
        if (strlen($payload)<4 || substr($payload,0,3)!=="QS\x01") {
            throw new RuntimeException('Invalid envelope version');
        }
        $length = ord($payload[3]);
        $offset = 4+$length;
        $headerLength = $offset+self::WRAPPED_LENGTH+12;
        if ($length<1 || $length>64 || strlen($payload)<$headerLength+16 || strlen($payload)>$headerLength+16+self::MAX_DATA) {
            throw new RuntimeException('Invalid envelope length');
        }
        $id = substr($payload,4,$length);
        $wrapped = substr($payload,$offset,self::WRAPPED_LENGTH);
        $nonce = substr($payload,$offset+self::WRAPPED_LENGTH,12);
        $header = $this->header($id,$wrapped,$nonce);
        return [$id,$wrapped,$nonce,$header,substr($payload,$headerLength,16),substr($payload,$headerLength+16)];
    }

    private function validateContext(string $context): void
    {
        if (strlen($context)>4096) {
            throw new RuntimeException('Context too large');
        }
    }

    private function aad(string $header,string $context): string
    {
        return self::DOMAIN.pack('N',strlen($context)).$context.$header;
    }
}
