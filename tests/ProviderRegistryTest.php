<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\HybridKemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use DigitalCraftLabs\QuantumShield\Keys\KeyDescriptor;
use DigitalCraftLabs\QuantumShield\Keys\RoutedEncryption;
use DigitalCraftLabs\QuantumShield\Providers\ProviderRegistry;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ProviderRegistryTest extends TestCase
{
    public function testLegacyCompatibility(): void
    {
        $kem=$this->createMock(KemProvider::class);
        $kem->method('encapsulate')->willReturn(['ciphertext'=>str_repeat('c',1088),'secret'=>str_repeat('s',32)]);
        $kem->method('decapsulate')->willReturn(str_repeat('s',32));
        $registry=new ProviderRegistry();
        $registry->register('openssl','ML-KEM-768','pem-v1',$kem);
        $descriptor=new KeyDescriptor('v1','openssl','ML-KEM-768','pem-v1');
        $legacy=new EncryptionManager($kem);
        $routed=new RoutedEncryption($registry);
        self::assertSame('old',$routed->decrypt($legacy->encrypt('old','pub'),$descriptor,'priv'));
        self::assertSame('new',$legacy->decrypt($routed->encrypt('new',$descriptor,'pub'),'priv'));
    }

    public function testWrongFormatFails(): void
    {
        $registry=new ProviderRegistry();
        $registry->register('openssl','ML-KEM-768','pem-v1',$this->createMock(KemProvider::class));
        $this->expectException(RuntimeException::class);
        $registry->resolve('openssl','ML-KEM-768','seed-v1');
    }

    public function testDuplicateFails(): void
    {
        $registry=new ProviderRegistry();
        $kem=$this->createMock(KemProvider::class);
        $registry->register('openssl','ML-KEM-768','pem-v1',$kem);
        $this->expectException(RuntimeException::class);
        $registry->register('openssl','ML-KEM-768','pem-v1',$kem);
    }

    public function testHybridCannotEnterLegacyRegistrySlot(): void
    {
        $registry=new ProviderRegistry();
        $this->expectException(RuntimeException::class);
        $registry->register('hybrid','ML-KEM-768','seed-v1',$this->createMock(HybridKemProvider::class));
    }

    public function testUnknownProviderDoesNotFallback(): void
    {
        $registry=new ProviderRegistry();
        $registry->register('openssl','ML-KEM-768','pem-v1',$this->createMock(KemProvider::class));
        $this->expectException(RuntimeException::class);
        $registry->resolve('missing','ML-KEM-768','pem-v1');
    }
}
