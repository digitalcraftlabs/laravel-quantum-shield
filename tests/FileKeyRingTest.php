<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;
use DigitalCraftLabs\QuantumShield\Storage\FileKeyRing;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class FileKeyRingTest extends TestCase
{
    private string $dir;
    protected function setUp(): void
    {
        $this->dir=sys_get_temp_dir().'/qs-test-'.bin2hex(random_bytes(16));
        mkdir($this->dir,0700);
    }
    protected function tearDown(): void
    {
        foreach (scandir($this->dir) as $name) {
            if ($name!=='.' && $name!=='..') { unlink($this->dir.'/'.$name); }
        }
        rmdir($this->dir);
    }
    public function testPersistenceAndRotation(): void
    {
        $master=random_bytes(32);
        $ring=new FileKeyRing($this->dir,$master);
        $ring->add('v1','public-one','private-one');
        $ring->activate('v1');
        $ring->add('v2','public-two','private-two');
        $ring->activate('v2');
        $fresh=new FileKeyRing($this->dir,$master);
        self::assertSame('v2',$fresh->activeId());
        self::assertSame('private-one',$fresh->privateKey('v1'));
        self::assertStringNotContainsString('private-one',file_get_contents($this->dir.'/v1.key'));
        self::assertSame(0600,fileperms($this->dir.'/v1.key')&0777);
    }
    public function testWrongMasterFails(): void
    {
        $ring=new FileKeyRing($this->dir,random_bytes(32));
        $ring->add('v1','pub','priv');
        $wrong=new FileKeyRing($this->dir,random_bytes(32));
        $this->expectException(RuntimeException::class);
        $wrong->privateKey('v1');
    }
    public function testDuplicateFails(): void
    {
        $ring=new FileKeyRing($this->dir,random_bytes(32));
        $ring->add('v1','pub','priv');
        $this->expectException(RuntimeException::class);
        $ring->add('v1','other','other');
    }

    public function testKeyInventoryIsSortedAndContainsIdentifiersOnly(): void
    {
        $ring=new FileKeyRing($this->dir,random_bytes(32));
        $ring->add('v2','public-two','private-two');
        $ring->add('v1','public-one','private-one');

        self::assertSame(['v1','v2'],$ring->keyIds());
        self::assertStringNotContainsString('private-one',json_encode($ring->keyIds(),JSON_THROW_ON_ERROR));
    }
}
