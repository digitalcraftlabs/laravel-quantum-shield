<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use DigitalCraftLabs\QuantumShield\EnvelopeManager;
use DigitalCraftLabs\QuantumShield\Storage\InMemoryKeyRing;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EnvelopeManagerTest extends TestCase
{
    private function setupEnvelope(): array
    {
        // Deliberately non-cryptographic KEM test double; never used outside tests.
        $kem = $this->createMock(KemProvider::class);
        $kem->method('encapsulate')->willReturnCallback(fn(string $key) => ['ciphertext'=>str_repeat('c',1088),'secret'=>hash('sha256',$key,true)]);
        $kem->method('decapsulate')->willReturnCallback(fn(string $key,string $ct) => hash('sha256',$key,true));
        $ring = new InMemoryKeyRing();
        $ring->add('v1','one','one');
        $ring->add('v2','two','two');
        $ring->activate('v1');
        return [new EnvelopeManager(new EncryptionManager($kem),$ring),$ring];
    }

    public function testRotationPreservesOldReads(): void
    {
        [$manager,$ring] = $this->setupEnvelope();
        $old = $manager->encrypt('secret','tenant:1');
        $ring->activate('v2');
        self::assertSame('secret',$manager->decrypt($old,'tenant:1'));
        $new = $manager->rotate($old,'tenant:1');
        self::assertSame('v2',substr($new,4,2));
        self::assertNotSame($old,$new);
        self::assertSame('secret',$manager->decrypt($new,'tenant:1'));
    }

    public function testContextMismatchFails(): void
    {
        [$manager] = $this->setupEnvelope();
        $payload = $manager->encrypt('secret','tenant:1');
        $this->expectException(RuntimeException::class);
        $manager->decrypt($payload,'tenant:2');
    }

    public function testTamperingFails(): void
    {
        [$manager] = $this->setupEnvelope();
        $payload = $manager->encrypt('secret');
        $payload[strlen($payload)-1] = chr(ord($payload[strlen($payload)-1])^1);
        $this->expectException(RuntimeException::class);
        $manager->decrypt($payload);
    }

    public function testUnknownKeyFails(): void
    {
        [$manager] = $this->setupEnvelope();
        $payload = $manager->encrypt('secret');
        $payload[5] = '9';
        $this->expectException(RuntimeException::class);
        $manager->decrypt($payload);
    }
}
