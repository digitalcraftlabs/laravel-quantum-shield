<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\KemProvider;
use RuntimeException;
use SensitiveParameter;

/** Experimental CLI adapter for OpenSSL 3.5+. Requires a trusted local executable. */
final class OpenSslKemProvider implements KemProvider
{
    public function __construct(private readonly string $binary = '/usr/bin/openssl')
    {
        if (!str_starts_with($binary, '/') || !is_executable($binary)) {
            throw new RuntimeException('An absolute executable OpenSSL path is required');
        }
    }

    /** Keys are PEM encoded, ciphertext and shared secret are binary. */
    public function generateKeyPair(): array
    {
        return $this->workspace(function (string $dir): array {
            $this->run(['genpkey', '-algorithm', 'ML-KEM-768', '-out', 'private.pem'], $dir);
            $this->run(['pkey', '-in', 'private.pem', '-pubout', '-out', 'public.pem'], $dir);
            return ['privateKey'=>$this->read($dir.'/private.pem'), 'publicKey'=>$this->read($dir.'/public.pem')];
        });
    }

    public function encapsulate(string $publicKey): array
    {
        return $this->workspace(function (string $dir) use ($publicKey): array {
            $this->write($dir.'/public.pem', $publicKey);
            $this->run(['pkeyutl','-encap','-inkey','public.pem','-pubin','-out','ciphertext','-secret','secret'], $dir);
            return ['ciphertext'=>$this->read($dir.'/ciphertext',1088), 'secret'=>$this->read($dir.'/secret',32)];
        });
    }

    public function decapsulate(#[SensitiveParameter] string $privateKey, string $ciphertext): string
    {
        if (strlen($ciphertext) !== 1088) {
            throw new RuntimeException('Invalid ML-KEM-768 ciphertext length');
        }
        return $this->workspace(function (string $dir) use ($privateKey,$ciphertext): string {
            $this->write($dir.'/private.pem',$privateKey);
            $this->write($dir.'/ciphertext',$ciphertext);
            $this->run(['pkeyutl','-decap','-inkey','private.pem','-in','ciphertext','-secret','secret'],$dir);
            return $this->read($dir.'/secret',32);
        });
    }

    private function workspace(callable $callback): mixed
    {
        $dir = sys_get_temp_dir().'/quantum-shield-'.bin2hex(random_bytes(16));
        if (!mkdir($dir,0700)) {
            throw new RuntimeException('Cannot create private workspace');
        }
        try {
            return $callback($dir);
        } finally {
            foreach (['private.pem','public.pem','ciphertext','secret'] as $name) {
                if (is_file($dir.'/'.$name)) {
                    unlink($dir.'/'.$name);
                }
            }
            rmdir($dir);
        }
    }

    private function run(array $args, string $dir): void
    {
        // No shell, no key material in command arguments, no inherited OpenSSL configuration.
        $process = proc_open([$this->binary,...$args], [
            0=>['file','/dev/null','r'],
            1=>['file','/dev/null','w'],
            2=>['file','/dev/null','w'],
        ], $pipes, $dir, ['PATH'=>'/usr/bin:/bin','OPENSSL_CONF'=>'/dev/null','LC_ALL'=>'C']);
        if (!is_resource($process)) {
            throw new RuntimeException('Cannot start OpenSSL');
        }
        $deadline = hrtime(true)+10_000_000_000;
        do {
            $status = proc_get_status($process);
            if (!$status['running']) {
                $code = $status['exitcode'];
                proc_close($process);
                if ($code !== 0) {
                    throw new RuntimeException('OpenSSL operation failed');
                }
                return;
            }
            usleep(10000);
        } while (hrtime(true)<$deadline);
        proc_terminate($process,9);
        proc_close($process);
        throw new RuntimeException('OpenSSL operation timed out');
    }

    private function write(string $path, #[SensitiveParameter] string $data): void
    {
        if (strlen($data)>16384 || file_put_contents($path,$data)!==strlen($data) || !chmod($path,0600)) {
            throw new RuntimeException('Cannot write key workspace');
        }
    }

    private function read(string $path, ?int $length = null): string
    {
        $data = file_get_contents($path,false,null,0,16385);
        if ($data===false || $data==='' || strlen($data)>16384 || ($length!==null && strlen($data)!==$length)) {
            throw new RuntimeException('Invalid OpenSSL output');
        }
        return $data;
    }
}
