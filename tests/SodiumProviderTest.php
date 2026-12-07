<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Providers\SodiumKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\SodiumXWingProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SodiumProviderTest extends TestCase
{
    public function testMlKem(): void
    {
        if (!function_exists('sodium_crypto_kem_mlkem768_keypair')) {
            if (getenv('QUANTUM_SHIELD_REQUIRE_SODIUM')) { self::fail('ML-KEM API missing'); }
            $this->expectException(RuntimeException::class);
            new SodiumKemProvider();
            return;
        }
        $provider=new SodiumKemProvider();
        $keys=$provider->generateKeyPair();
        $result=$provider->encapsulate($keys['publicKey']);
        self::assertSame($result['secret'],$provider->decapsulate($keys['privateKey'],$result['ciphertext']));
        $manager=new EncryptionManager($provider);
        self::assertSame('test',$manager->decrypt($manager->encrypt('test',$keys['publicKey']),$keys['privateKey']));
    }

    public function testXWing(): void
    {
        if (!function_exists('sodium_crypto_kem_keypair')) {
            if (getenv('QUANTUM_SHIELD_REQUIRE_SODIUM')) { self::fail('X-Wing API missing'); }
            $this->expectException(RuntimeException::class);
            new SodiumXWingProvider();
            return;
        }
        $provider=new SodiumXWingProvider();
        self::assertNotInstanceOf(KemProvider::class,$provider);
        $keys=$provider->generateKeyPair();
        $result=$provider->encapsulate($keys['publicKey']);
        self::assertSame(1120,strlen($result['ciphertext']));
        self::assertSame($result['secret'],$provider->decapsulate($keys['privateKey'],$result['ciphertext']));
        $this->expectException(RuntimeException::class);
        $provider->decapsulate($keys['privateKey'],substr($result['ciphertext'],0,1088));
    }
}
