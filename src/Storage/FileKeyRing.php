<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Storage;

use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use RuntimeException;
use SensitiveParameter;

/** Experimental local store. Requires an exclusive, trusted POSIX directory. */
final class FileKeyRing implements KeyRing
{
    public function __construct(private readonly string $directory, #[SensitiveParameter] private readonly string $masterKey)
    {
        if (strlen($masterKey)!==32 || !str_starts_with($directory,'/') || !is_dir($directory) || is_link($directory) || (fileperms($directory)&0077)!==0) {
            throw new RuntimeException('Require a 32-byte master key and an existing private absolute directory');
        }
    }

    public function add(string $id,string $publicKey,#[SensitiveParameter] string $privateKey): void
    {
        $this->validate($id);
        if ($publicKey==='' || $privateKey==='' || strlen($publicKey)>16384 || strlen($privateKey)>16384) {
            throw new RuntimeException('Invalid key material');
        }
        $this->locked(function() use ($id,$publicKey,$privateKey): void {
            $path=$this->directory.'/'.$id.'.key';
            if (file_exists($path) || is_link($path)) {
                throw new RuntimeException('Key already exists');
            }
            $data=json_encode(['public'=>base64_encode($publicKey),'private'=>base64_encode($privateKey)],JSON_THROW_ON_ERROR);
            $this->atomic($path,$this->seal($data,'key:'.$id));
        });
    }

    public function activate(string $id): void
    {
        $this->validate($id);
        $this->locked(function() use ($id): void {
            $this->readKey($id);
            $this->atomic($this->directory.'/active',$this->seal($id,'active'));
        });
    }

    public function activeId(): string
    {
        $id=$this->open($this->read($this->directory.'/active'),'active');
        $this->validate($id);
        return $id;
    }

    /** @return list<string> Key identifiers only; never returns key material. */
    public function keyIds(): array
    {
        return $this->locked(function(): array {
            $ids=[];
            foreach (scandir($this->directory) ?: [] as $name) {
                if (!str_ends_with($name,'.key')) {
                    continue;
                }
                $id=substr($name,0,-4);
                $this->validate($id);
                $path=$this->directory.'/'.$name;
                if (is_link($path) || !is_file($path) || (fileperms($path)&0077)!==0) {
                    throw new RuntimeException('Missing or insecure key file');
                }
                $ids[]=$id;
            }
            sort($ids,SORT_STRING);
            return $ids;
        });
    }

    public function publicKey(string $id): string { return $this->readKey($id)['public']; }
    public function privateKey(string $id): string { return $this->readKey($id)['private']; }

    private function readKey(string $id): array
    {
        $this->validate($id);
        $data=json_decode($this->open($this->read($this->directory.'/'.$id.'.key'),'key:'.$id),true,4,JSON_THROW_ON_ERROR);
        $result=[];
        foreach (['public','private'] as $name) {
            $value=base64_decode($data[$name]??'',true);
            if ($value===false || $value==='' || strlen($value)>16384) {
                throw new RuntimeException('Invalid stored key');
            }
            $result[$name]=$value;
        }
        return $result;
    }

    private function validate(string $id): void
    {
        if (!preg_match('/\A[a-zA-Z0-9_-]{1,64}\z/',$id)) {
            throw new RuntimeException('Invalid key identifier');
        }
    }

    private function seal(#[SensitiveParameter] string $data,string $context): string
    {
        $nonce=random_bytes(12);
        $tag='';
        $ct=openssl_encrypt($data,'aes-256-gcm',$this->masterKey,OPENSSL_RAW_DATA,$nonce,$tag,"QS-store-v1\0".$context,16);
        if ($ct===false || strlen($tag)!==16) {
            throw new RuntimeException('Key storage encryption failed');
        }
        return "\x01".$nonce.$tag.$ct;
    }

    private function open(string $data,string $context): string
    {
        if (strlen($data)<29 || $data[0]!=="\x01") {
            throw new RuntimeException('Invalid key storage format');
        }
        $plain=openssl_decrypt(substr($data,29),'aes-256-gcm',$this->masterKey,OPENSSL_RAW_DATA,substr($data,1,12),substr($data,13,16),"QS-store-v1\0".$context);
        if ($plain===false) {
            throw new RuntimeException('Key storage authentication failed');
        }
        return $plain;
    }

    private function read(string $path): string
    {
        if (is_link($path) || !is_file($path) || (fileperms($path)&0077)!==0) {
            throw new RuntimeException('Missing or insecure key file');
        }
        $data=file_get_contents($path,false,null,0,65537);
        if ($data===false || strlen($data)>65536) {
            throw new RuntimeException('Invalid key file');
        }
        return $data;
    }

    private function atomic(string $path,string $data): void
    {
        $temp=$this->directory.'/.tmp-'.bin2hex(random_bytes(16));
        $handle=fopen($temp,'xb');
        if ($handle===false) {
            throw new RuntimeException('Cannot create temporary file');
        }
        try {
            if (!chmod($temp,0600) || fwrite($handle,$data)!==strlen($data) || !fflush($handle) || !fsync($handle)) {
                throw new RuntimeException('Cannot persist key');
            }
            fclose($handle);
            if (!rename($temp,$path)) {
                throw new RuntimeException('Cannot publish key file');
            }
        } finally {
            if (is_resource($handle)) { fclose($handle); }
            if (is_file($temp)) { unlink($temp); }
        }
    }

    private function locked(callable $fn): mixed
    {
        $path=$this->directory.'/.lock';
        if (is_link($path)) { throw new RuntimeException('Invalid lock'); }
        $handle=fopen($path,'c+b');
        if ($handle===false) { throw new RuntimeException('Cannot open lock'); }
        try {
            if (!chmod($path,0600) || !flock($handle,LOCK_EX)) { throw new RuntimeException('Cannot acquire lock'); }
            return $fn();
        } finally {
            flock($handle,LOCK_UN);
            fclose($handle);
        }
    }

    public function __debugInfo(): array { return ['directory'=>$this->directory]; }
    public function __serialize(): array { throw new RuntimeException('Serialization forbidden'); }
}
