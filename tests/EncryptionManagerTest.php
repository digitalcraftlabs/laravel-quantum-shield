<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;
use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EncryptionManagerTest extends TestCase
{
    private function manager(): EncryptionManager
    {
        // Test double only; does not implement any cryptographic KEM.
        $kem = $this->createMock(KemProvider::class);
        $kem->method('encapsulate')->willReturn(['ciphertext'=>str_repeat('c',1088),'secret'=>str_repeat('s',32)]);
        $kem->method('decapsulate')->willReturn(str_repeat('s',32));
        return new EncryptionManager($kem);
    }

    public function testRoundTrip(): void
    {
        $manager = $this->manager();
        foreach (['', 'hello', random_bytes(100)] as $message) {
            $payload = $manager->encrypt($message, 'public');
            self::assertSame($message, $manager->decrypt($payload, 'private'));
            self::assertNotSame($payload, $manager->encrypt($message, 'public'));
        }
    }

    public function testTamperingFails(): void
    {
        $manager = $this->manager();
        $payload = $manager->encrypt('hello', 'public');
        $payload[1101] = chr(ord($payload[1101]) ^ 1);
        $this->expectException(RuntimeException::class);
        $manager->decrypt($payload, 'private');
    }

    public function testTruncatedEnvelopeFails(): void
    {
        $this->expectException(RuntimeException::class);
        $this->manager()->decrypt("\x01", 'private');
    }
}
