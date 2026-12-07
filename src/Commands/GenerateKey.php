<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Commands;
use Illuminate\Console\Command;
use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\Storage\FileKeyRing;

final class GenerateKey extends Command
{
    protected $signature='quantum-shield:key:generate {id} {--activate}';
    protected $description='Generate and store a new experimental ML-KEM key pair';

    public function handle(KemProvider $kem,KeyRing $ring): int
    {
        if (!$ring instanceof FileKeyRing) {
            $this->error('This command requires the local file key store.');
            return self::FAILURE;
        }
        $id=(string)$this->argument('id');
        if (!preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/',$id)) {
            $this->error('Invalid identifier.');
            return self::FAILURE;
        }
        $keys=$kem->generateKeyPair();
        $ring->add($id,$keys['publicKey'],$keys['privateKey']);
        if ($this->option('activate')) { $ring->activate($id); }
        $this->info('Key stored: '.$id);
        return self::SUCCESS;
    }
}
