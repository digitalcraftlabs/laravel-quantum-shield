<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Commands;

use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\Storage\FileKeyRing;
use Illuminate\Console\Command;
use RuntimeException;

final class ListKeys extends Command
{
    protected $signature='quantum-shield:key:list';
    protected $description='List stored key identifiers and the key active for new writes';

    public function handle(KeyRing $ring): int
    {
        if (!$ring instanceof FileKeyRing) {
            $this->error('This command requires the local file key store.');
            return self::FAILURE;
        }

        $ids=$ring->keyIds();
        if ($ids===[]) {
            $this->info('No keys have been generated.');
            return self::SUCCESS;
        }

        try {
            $active=$ring->activeId();
        } catch (RuntimeException) {
            $this->error('The active key marker is missing or could not be authenticated.');
            return self::FAILURE;
        }

        $this->table(['Key ID','Write status'],array_map(
            static fn(string $id): array=>[$id,$id===$active?'active':'read-only'],
            $ids,
        ));

        return self::SUCCESS;
    }
}
