<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Providers;

use DigitalCraftLabs\QuantumShield\Contracts\SignatureProvider;
use RuntimeException;
use SensitiveParameter;

/** Experimental ML-DSA-65 adapter. No fallback to other algorithms. */
final class OpenSslSignatureProvider implements SignatureProvider
{
    private const MAX_MESSAGE = 8388608;
    private const SIGNATURE_BYTES = 3309;
    // Canonical ML-DSA-65 SubjectPublicKeyInfo header (OID 2.16.840.1.101.3.4.3.18).
    private const SPKI_HEADER = "\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00";

    public function __construct(private readonly string $binary='/usr/bin/openssl')
    {
        if (!str_starts_with($binary,'/') || !is_executable($binary)) {
            throw new RuntimeException('An absolute executable OpenSSL path is required');
        }
    }

    public function generateKeyPair(): array
    {
        return $this->workspace(function(string $dir): array {
            $this->run(['genpkey','-algorithm','ML-DSA-65','-out','private.pem'],$dir);
            $this->run(['pkey','-in','private.pem','-pubout','-out','public.pem'],$dir);
            $this->validateKey($dir,false);
            return ['publicKey'=>$this->read($dir.'/public.pem',16384),'privateKey'=>$this->read($dir.'/private.pem',16384)];
        });
    }

    public function sign(#[SensitiveParameter] string $message,#[SensitiveParameter] string $privateKey): string
    {
        $this->checkMessage($message);
        return $this->workspace(function(string $dir) use ($message,$privateKey): string {
            $this->write($dir.'/private.pem',$privateKey,16384);
            $this->validateKey($dir,false);
            $this->write($dir.'/message',$message,self::MAX_MESSAGE);
            $this->run(['pkeyutl','-sign','-rawin','-inkey','private.pem','-in','message','-out','signature'],$dir);
            $signature=$this->read($dir.'/signature',self::SIGNATURE_BYTES);
            if (strlen($signature)!==self::SIGNATURE_BYTES) {
                throw new RuntimeException('Invalid signature length');
            }
            return $signature;
        });
    }

    public function verify(#[SensitiveParameter] string $message,string $signature,string $publicKey): bool
    {
        return $this->verifyWithContext($message,$signature,$publicKey,'');
    }

    /** Low-level FIPS 204 native context; distinct from application framing. */
    public function verifyWithContext(#[SensitiveParameter] string $message,string $signature,string $publicKey,string $context): bool
    {
        $this->checkMessage($message);
        if (strlen($context)>255) { throw new RuntimeException('Invalid native context length'); }
        if (strlen($signature)!==self::SIGNATURE_BYTES) { return false; }
        return $this->workspace(function(string $dir) use ($message,$signature,$publicKey,$context): bool {
            $this->write($dir.'/public.pem',$publicKey,16384);
            $this->validateKey($dir,true);
            $this->write($dir.'/message',$message,self::MAX_MESSAGE);
            $this->write($dir.'/signature',$signature,self::SIGNATURE_BYTES);
            $args=['pkeyutl','-verify','-rawin','-pubin','-inkey','public.pem','-in','message','-sigfile','signature'];
            if ($context!=='') { array_push($args,'-pkeyopt','hexcontext-string:'.bin2hex($context)); }
            return $this->run($args,$dir,true);
        });
    }

    private function validateKey(string $dir,bool $public): void
    {
        $args=['pkey','-in',$public?'public.pem':'private.pem'];
        if ($public) { $args[]='-pubin'; }
        $this->run([...$args,'-pubout','-outform','DER','-out','public.der'],$dir);
        $der=$this->read($dir.'/public.der',4096);
        if (strlen($der)!==strlen(self::SPKI_HEADER)+1952 || !str_starts_with($der,self::SPKI_HEADER)) {
            throw new RuntimeException('Expected an ML-DSA-65 key');
        }
    }

    private function checkMessage(#[SensitiveParameter] string $message): void
    {
        if (strlen($message)>self::MAX_MESSAGE) { throw new RuntimeException('Message too large'); }
    }

    private function workspace(callable $fn): mixed
    {
        $dir=sys_get_temp_dir().'/qs-sign-'.bin2hex(random_bytes(16));
        if (!mkdir($dir,0700)) { throw new RuntimeException('Cannot create workspace'); }
        try { return $fn($dir); }
        finally {
            foreach (['private.pem','public.pem','public.der','message','signature'] as $name) {
                if (is_file($dir.'/'.$name)) { unlink($dir.'/'.$name); }
            }
            rmdir($dir);
        }
    }

    private function write(string $path,#[SensitiveParameter] string $data,int $max): void
    {
        if (strlen($data)>$max || file_put_contents($path,$data)!==strlen($data) || !chmod($path,0600)) {
            throw new RuntimeException('Cannot write workspace');
        }
    }

    private function read(string $path,int $max): string
    {
        $value=file_get_contents($path,false,null,0,$max+1);
        if ($value===false || $value==='' || strlen($value)>$max) { throw new RuntimeException('Invalid OpenSSL output'); }
        return $value;
    }

    private function run(array $args,string $dir,bool $verification=false): bool
    {
        $proc=proc_open([$this->binary,...$args],[0=>['file','/dev/null','r'],1=>['file','/dev/null','w'],2=>['file','/dev/null','w']],$pipes,$dir,['PATH'=>'/usr/bin:/bin','OPENSSL_CONF'=>'/dev/null','LC_ALL'=>'C']);
        if (!is_resource($proc)) { throw new RuntimeException('Cannot start OpenSSL'); }
        $deadline=hrtime(true)+10_000_000_000;
        do {
            $status=proc_get_status($proc);
            if (!$status['running']) {
                $code=$status['exitcode'];
                proc_close($proc);
                if ($code===0) { return true; }
                // pkeyutl can use different non-zero exit codes for invalid signatures
                // across OpenSSL builds. Verification is a predicate: every completed
                // verification operation that does not succeed must return false.
                if ($verification) { return false; }
                throw new RuntimeException('OpenSSL operation failed');
            }
            usleep(10000);
        } while (hrtime(true)<$deadline);
        proc_terminate($proc,9);
        proc_close($proc);
        throw new RuntimeException('OpenSSL operation timed out');
    }
}
