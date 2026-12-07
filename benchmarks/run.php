<?php
declare(strict_types=1);
require __DIR__.'/../vendor/autoload.php';

use DigitalCraftLabs\QuantumShield\EncryptionManager;
use DigitalCraftLabs\QuantumShield\Providers\OpenSslKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\OpenSslSignatureProvider;
use Illuminate\Encryption\Encrypter;

$count=filter_var($argv[1]??'100',FILTER_VALIDATE_INT,['options'=>['min_range'=>1,'max_range'=>10000]]);
if ($count===false) {
    fwrite(STDERR,"Usage: php benchmarks/run.php [1-10000 iterations]\n");
    exit(1);
}
$binary=getenv('QUANTUM_SHIELD_OPENSSL')?:'/usr/bin/openssl';
$kem=new OpenSslKemProvider($binary);
$signer=new OpenSslSignatureProvider($binary);
$keys=$kem->generateKeyPair();
$signKeys=$signer->generateKeyPair();
$manager=new EncryptionManager($kem);
$baseline=new Encrypter(random_bytes(32),'AES-256-CBC');
$data=random_bytes(1024);
$payload=$manager->encrypt($data,$keys['publicKey']);
$classic=$baseline->encryptString($data);
$sig=$signer->sign($data,$signKeys['privateKey']);

function measure(string $name,int $count,callable $fn): array
{
    for ($i=0;$i<3;$i++) { $fn(); }
    $samples=[];
    $start=hrtime(true);
    for ($i=0;$i<$count;$i++) {
        $t=hrtime(true);
        $fn();
        $samples[]=(hrtime(true)-$t)/1e6;
    }
    $seconds=(hrtime(true)-$start)/1e9;
    sort($samples,SORT_NUMERIC);
    $p=fn(float $q)=>$samples[max(0,(int)ceil($count*$q)-1)];
    return ['operation'=>$name,'iterations'=>$count,'mean_ms'=>array_sum($samples)/$count,
        'p50_ms'=>$p(.5),'p95_ms'=>$p(.95),'p99_ms'=>$p(.99),'ops_per_second'=>$count/$seconds];
}

$results=[
    measure('laravel_encrypt',$count,fn()=>$baseline->encryptString($data)),
    measure('laravel_decrypt',$count,function() use ($baseline,$classic,$data) { if ($baseline->decryptString($classic)!==$data) { throw new RuntimeException('Mismatch'); } }),
    measure('ml_kem_encrypt',$count,fn()=>$manager->encrypt($data,$keys['publicKey'])),
    measure('ml_kem_decrypt',$count,function() use ($manager,$payload,$keys,$data) { if ($manager->decrypt($payload,$keys['privateKey'])!==$data) { throw new RuntimeException('Mismatch'); } }),
    measure('ml_dsa_sign',$count,fn()=>$signer->sign($data,$signKeys['privateKey'])),
    measure('ml_dsa_verify',$count,function() use ($signer,$data,$sig,$signKeys) { if (!$signer->verify($data,$sig,$signKeys['publicKey'])) { throw new RuntimeException('Invalid signature'); } }),
];
echo json_encode(['php'=>PHP_VERSION,'php_openssl'=>OPENSSL_VERSION_TEXT,'os'=>PHP_OS_FAMILY,'payload_bytes'=>strlen($data),'kem_envelope_bytes'=>strlen($payload),'laravel_encoded_bytes'=>strlen($classic),'signature_bytes'=>strlen($sig),'php_peak_memory_bytes'=>memory_get_peak_usage(true),'results'=>$results],JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR).PHP_EOL;
