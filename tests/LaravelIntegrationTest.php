<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Casts\QuantumEncrypted;
use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\EnvelopeManager;
use DigitalCraftLabs\QuantumShield\QuantumShieldServiceProvider;
use DigitalCraftLabs\QuantumShield\Storage\InMemoryKeyRing;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use RuntimeException;

final class LaravelIntegrationTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [QuantumShieldServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('database.default','testing');
        $app['config']->set('database.connections.testing',[
            'driver'=>'sqlite','database'=>':memory:','prefix'=>'',
        ]);
        $app['config']->set('quantum-shield.provider',null);
        $app['config']->set('quantum-shield.key_store',null);
    }

    private function bindTestProviders(): void
    {
        // Non-cryptographic mock, strictly confined to tests.
        $kem=$this->createMock(KemProvider::class);
        $kem->method('encapsulate')->willReturnCallback(fn(string $key)=>[
            'ciphertext'=>random_bytes(1088),'secret'=>hash('sha256',$key,true),
        ]);
        $kem->method('decapsulate')->willReturnCallback(fn(string $key)=>hash('sha256',$key,true));
        $ring=new InMemoryKeyRing();
        $ring->add('v1','test-key','test-key');
        $ring->activate('v1');
        $this->app->instance(KemProvider::class,$kem);
        $this->app->instance(KeyRing::class,$ring);
    }

    public function testDatabaseRoundTripAndSerialization(): void
    {
        $this->bindTestProviders();
        Schema::create('shield_records',function(Blueprint $table): void {
            $table->id();
            $table->string('encryption_context')->unique();
            $table->text('secret')->nullable();
        });
        $model=new ShieldRecord();
        $model->encryption_context='record-1';
        $model->secret='private message';
        $model->save();
        $raw=DB::table('shield_records')->where('id',$model->id)->value('secret');
        self::assertStringStartsWith('qs1:',$raw);
        self::assertStringNotContainsString('private message',$raw);
        $fresh=$model->fresh();
        self::assertSame('private message',$fresh->secret);
        self::assertArrayNotHasKey('secret',$fresh->toArray());
        DB::table('shield_records')->where('id',$model->id)->update(['encryption_context'=>'record-2']);
        $this->expectException(RuntimeException::class);
        $model->fresh()->secret;
    }

    public function testMissingContextFails(): void
    {
        $this->bindTestProviders();
        $this->expectException(RuntimeException::class);
        $model=new ShieldRecord();
        $model->secret='private message';
    }

    public function testMissingProviderFailsClosed(): void
    {
        $this->expectException(RuntimeException::class);
        $this->app->make(EnvelopeManager::class);
    }

    public function testArtisanCommandsAreRegistered(): void
    {
        $this->artisan('list',['--raw'=>true])
            ->expectsOutputToContain('quantum-shield:key:generate')
            ->expectsOutputToContain('quantum-shield:key:activate')
            ->expectsOutputToContain('quantum-shield:key:list')
            ->assertExitCode(0);
    }
}

final class ShieldRecord extends Model
{
    protected $table='shield_records';
    public $timestamps=false;
    protected $hidden=['secret'];
    protected function casts(): array
    {
        return ['secret'=>QuantumEncrypted::class];
    }
}
