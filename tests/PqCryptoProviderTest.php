<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;
use DigitalCraftLabs\QuantumShield\Providers\PqCryptoKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\PqCryptoSignatureProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class PqCryptoProviderTest extends TestCase
{
    public function testKem(): void
    {
        if (!extension_loaded('pqcrypto')) {
            if (getenv('QUANTUM_SHIELD_REQUIRE_PQCRYPTO')) { self::fail('Required extension missing'); }
            $this->expectException(RuntimeException::class);
            new PqCryptoKemProvider();
            return;
        }
        $kem=new PqCryptoKemProvider();
        $keys=$kem->generateKeyPair();
        $result=$kem->encapsulate($keys['publicKey']);
        self::assertSame($result['secret'],$kem->decapsulate($keys['privateKey'],$result['ciphertext']));
        $manager=new EncryptionManager($kem);
        self::assertSame('test',$manager->decrypt($manager->encrypt('test',$keys['publicKey']),$keys['privateKey']));
    }

    public function testSignature(): void
    {
        if (!extension_loaded('pqcrypto')) {
            if (getenv('QUANTUM_SHIELD_REQUIRE_PQCRYPTO')) { self::fail('Required extension missing'); }
            $this->expectException(RuntimeException::class);
            new PqCryptoSignatureProvider();
            return;
        }
        $provider=new PqCryptoSignatureProvider();
        $keys=$provider->generateKeyPair();
        $signature=$provider->sign('test',$keys['privateKey']);
        self::assertTrue($provider->verify('test',$signature,$keys['publicKey']));
        self::assertFalse($provider->verify('changed',$signature,$keys['publicKey']));
    }
}
