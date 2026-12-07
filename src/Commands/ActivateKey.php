<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Commands;
use Illuminate\Console\Command;
use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\Storage\FileKeyRing;

final class ActivateKey extends Command
{
    protected $signature='quantum-shield:key:activate {id}';
    protected $description='Activate an existing key for new writes';
    public function handle(KeyRing $ring): int
    {
        if (!$ring instanceof FileKeyRing) {
            $this->error('This command requires the local file key store.');
            return self::FAILURE;
        }
        $ring->activate((string)$this->argument('id'));
        $this->info('Active key updated. Existing data has not been migrated.');
        return self::SUCCESS;
    }
}
