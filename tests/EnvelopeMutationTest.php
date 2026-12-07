<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\EncryptionManager;
use DigitalCraftLabs\QuantumShield\EnvelopeManager;
use DigitalCraftLabs\QuantumShield\Storage\InMemoryKeyRing;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EnvelopeMutationTest extends TestCase
{
    public function testMalformedAndMutatedEnvelopesFailClosed(): void
    {
        $kem=$this->createMock(KemProvider::class);
        $kem->method('encapsulate')->willReturn(['ciphertext'=>str_repeat('c',1088),'secret'=>str_repeat('s',32)]);
        $kem->method('decapsulate')->willReturn(str_repeat('s',32));
        $ring=new InMemoryKeyRing();
        $ring->add('v1','pub','priv');
        $ring->activate('v1');
        $manager=new EnvelopeManager(new EncryptionManager($kem),$ring);
        $valid=$manager->encrypt('test payload','record:1');
        self::assertSame('test payload',$manager->decrypt($valid,'record:1'));
        $cases=['',substr($valid,0,3),substr($valid,0,-1),$valid."\0"];
        foreach ([0,2,3,4,5,6,1090,1154,1160,1170,strlen($valid)-1] as $i) {
            $mutated=$valid;
            $mutated[$i]=chr(ord($mutated[$i])^1);
            $cases[]=$mutated;
        }
        foreach ($cases as $i=>$payload) {
            try {
                $manager->decrypt($payload,'record:1');
                self::fail('Accepted malformed case '.$i);
            } catch (RuntimeException) {
                self::assertTrue(true);
            }
        }
    }
}
