<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Providers\OpenSslSignatureProvider;
use DigitalCraftLabs\QuantumShield\SignatureManager;
use PHPUnit\Framework\TestCase;

final class OpenSslSignatureProviderTest extends TestCase
{
    public function testNativeSignatures(): void
    {
        $binary=getenv('QUANTUM_SHIELD_OPENSSL');
        if (!$binary) { self::markTestSkipped('Native OpenSSL required'); }
        $manager=new SignatureManager(new OpenSslSignatureProvider($binary));
        $keys=$manager->generateKeyPair();
        $other=$manager->generateKeyPair();
        $sig=$manager->sign('contract',$keys['privateKey'],'contract:v1');
        self::assertSame(3309,strlen($sig));
        self::assertTrue($manager->verify('contract',$sig,$keys['publicKey'],'contract:v1'));
        self::assertFalse($manager->verify('modified',$sig,$keys['publicKey'],'contract:v1'));
        self::assertFalse($manager->verify('contract',$sig,$keys['publicKey'],'contract:v2'));
        self::assertFalse($manager->verify('contract',$sig,$other['publicKey'],'contract:v1'));
        self::assertFalse($manager->verify('contract',substr($sig,1),$keys['publicKey'],'contract:v1'));
    }
}
