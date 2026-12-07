<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield;

use Illuminate\Support\ServiceProvider;
use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\Providers\OpenSslKemProvider;
use DigitalCraftLabs\QuantumShield\Storage\FileKeyRing;
use DigitalCraftLabs\QuantumShield\Commands\GenerateKey;
use DigitalCraftLabs\QuantumShield\Commands\ActivateKey;
use DigitalCraftLabs\QuantumShield\Commands\ListKeys;
use DigitalCraftLabs\QuantumShield\Commands\RotateEncryptedData;
use RuntimeException;

final class QuantumShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/quantum-shield.php','quantum-shield');
        if (!$this->app->bound(KemProvider::class) && $this->app['config']->get('quantum-shield.provider')==='openssl-cli') {
            $this->app->singleton(KemProvider::class,fn($app)=>new OpenSslKemProvider($app['config']->get('quantum-shield.openssl_binary')));
        }
        if (!$this->app->bound(KeyRing::class) && $this->app['config']->get('quantum-shield.key_store')==='file') {
            $this->app->singleton(KeyRing::class,function($app) {
                $value=$app['config']->get('quantum-shield.master_key');
                $key=is_string($value) && str_starts_with($value,'base64:') ? base64_decode(substr($value,7),true) : false;
                if ($key===false || strlen($key)!==32) { throw new RuntimeException('Configure a separate 32-byte storage master key'); }
                return new FileKeyRing($app['config']->get('quantum-shield.key_directory'),$key);
            });
        }
        $this->app->singleton(EncryptionManager::class,function($app) {
            if (!$app->bound(KemProvider::class)) { throw new RuntimeException('Configure an ML-KEM provider first.'); }
            return new EncryptionManager($app->make(KemProvider::class));
        });
        $this->app->singleton(EnvelopeManager::class,function($app) {
            if (!$app->bound(KeyRing::class)) { throw new RuntimeException('Configure a key ring first.'); }
            return new EnvelopeManager($app->make(EncryptionManager::class),$app->make(KeyRing::class));
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__.'/../config/quantum-shield.php'=>config_path('quantum-shield.php')],'quantum-shield-config');
            $this->commands([GenerateKey::class,ActivateKey::class,ListKeys::class,RotateEncryptedData::class]);
        }
    }
}
