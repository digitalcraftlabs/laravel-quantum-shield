<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;
use DigitalCraftLabs\QuantumShield\Providers\OpenSslKemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class OpenSslKemProviderTest extends TestCase
{
    public function testRealKemAndEnvelope(): void
    {
        $binary = getenv('QUANTUM_SHIELD_OPENSSL');
        if (!$binary) {
            self::markTestSkipped('Set QUANTUM_SHIELD_OPENSSL to an OpenSSL 3.5+ executable');
        }
        $kem = new OpenSslKemProvider($binary);
        $keys = $kem->generateKeyPair();
        $result = $kem->encapsulate($keys['publicKey']);
        self::assertSame(1088,strlen($result['ciphertext']));
        self::assertSame(32,strlen($result['secret']));
        self::assertSame($result['secret'],$kem->decapsulate($keys['privateKey'],$result['ciphertext']));
        $manager = new EncryptionManager($kem);
        $payload = $manager->encrypt('DigitalCraftLabs',$keys['publicKey']);
        self::assertSame('DigitalCraftLabs',$manager->decrypt($payload,$keys['privateKey']));
        $other = $kem->generateKeyPair();
        $this->expectException(RuntimeException::class);
        $manager->decrypt($payload,$other['privateKey']);
    }
}
