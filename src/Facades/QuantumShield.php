<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Facades;
use Illuminate\Support\Facades\Facade;
use DigitalCraftLabs\QuantumShield\EncryptionManager;

final class QuantumShield extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return EncryptionManager::class;
    }
}
