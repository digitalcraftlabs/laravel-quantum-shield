<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield;

use Illuminate\Support\ServiceProvider;
use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use RuntimeException;

final class QuantumShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(EncryptionManager::class, function ($app) {
            if (!$app->bound(KemProvider::class)) {
                throw new RuntimeException('Configure an independently reviewed ML-KEM-768 provider first.');
            }
            return new EncryptionManager($app->make(KemProvider::class));
        });
    }
}
