<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;

use DigitalCraftLabs\QuantumShield\Providers\OpenSslKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\OpenSslSignatureProvider;
use DigitalCraftLabs\QuantumShield\Providers\SodiumKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\PqCryptoKemProvider;
use DigitalCraftLabs\QuantumShield\Providers\PqCryptoSignatureProvider;
use PHPUnit\Framework\TestCase;

final class AcvpVectorTest extends TestCase
{
    private function vectors(): array
    {
        return json_decode(file_get_contents(__DIR__.'/fixtures/acvp.json'),true,512,JSON_THROW_ON_ERROR);
    }

    private function pem(string $label,string $der): string
    {
        return "-----BEGIN ".$label."-----\n".chunk_split(base64_encode($der),64,"\n")."-----END ".$label."-----\n";
    }

    private function tlv(int $tag,string $data): string
    {
        $n=strlen($data);
        $length=$n<128?chr($n):($n<256?"\x81".chr($n):"\x82".pack('n',$n));
        return chr($tag).$length.$data;
    }

    private function kemPrivate(string $dk): string
    {
        // RFC 9935 expandedKey CHOICE, ML-KEM-768 OID 2.16.840.1.101.3.4.4.2.
        self::assertSame(2400,strlen($dk));
        return $this->pem('PRIVATE KEY',$this->tlv(0x30,"\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02".$this->tlv(4,$this->tlv(4,$dk))));
    }

    private function publicPem(string $raw,int $oidFamily,int $oidAlgorithm): string
    {
        $algorithm="\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04".chr($oidFamily).chr($oidAlgorithm);
        return $this->pem('PUBLIC KEY',$this->tlv(0x30,$algorithm.$this->tlv(3,"\x00".$raw)));
    }

    public function testOpenSslKnownDecapsulationAnswers(): void
    {
        $binary=getenv('QUANTUM_SHIELD_OPENSSL');
        if (!$binary) { self::markTestSkipped('Native OpenSSL required'); }
        $provider=new OpenSslKemProvider($binary);
        foreach ($this->vectors()['kem'] as $v) {
            self::assertSame(hex2bin($v['k']),$provider->decapsulate($this->kemPrivate(hex2bin($v['dk'])),hex2bin($v['c'])),'ACVP tcId '.$v['tcId']);
        }
    }

    public function testSodiumKnownDecapsulationAnswers(): void
    {
        if (!function_exists('sodium_crypto_kem_mlkem768_keypair')) {
            if (getenv('QUANTUM_SHIELD_REQUIRE_SODIUM')) { self::fail('Sodium missing'); }
            self::markTestSkipped('Native Sodium required');
        }
        $provider=new SodiumKemProvider();
        foreach ($this->vectors()['kem'] as $v) {
            self::assertSame(hex2bin($v['k']),$provider->decapsulate(hex2bin($v['dk']),hex2bin($v['c'])),'ACVP tcId '.$v['tcId']);
        }
    }

    public function testOpenSslSignatureReferenceVectors(): void
    {
        $binary=getenv('QUANTUM_SHIELD_OPENSSL');
        if (!$binary) { self::markTestSkipped('Native OpenSSL required'); }
        $provider=new OpenSslSignatureProvider($binary);
        foreach ($this->vectors()['signature'] as $v) {
            $key=$this->publicPem(hex2bin($v['pk']),3,18);
            self::assertSame($v['testPassed'],$provider->verifyWithContext(hex2bin($v['message']),hex2bin($v['signature']),$key,hex2bin($v['context'])),'ACVP tcId '.$v['tcId']);
        }
    }

    public function testRustCryptoToOpenSslInteroperability(): void
    {
        $binary=getenv('QUANTUM_SHIELD_OPENSSL');
        if (!$binary || !extension_loaded('pqcrypto')) {
            self::markTestSkipped('Both native backends required');
        }
        $rust=new PqCryptoKemProvider();
        $openssl=new OpenSslKemProvider($binary);
        $keys=$rust->generateKeyPair();
        $public=$this->publicPem($keys['publicKey'],4,2);
        $result=$openssl->encapsulate($public);
        self::assertSame($result['secret'],$rust->decapsulate($keys['privateKey'],$result['ciphertext']));
        $signer=new PqCryptoSignatureProvider();
        $signKeys=$signer->generateKeyPair();
        $signature=$signer->sign('interoperability',$signKeys['privateKey']);
        self::assertTrue((new OpenSslSignatureProvider($binary))->verify('interoperability',$signature,$this->publicPem($signKeys['publicKey'],3,18)));
    }
}
