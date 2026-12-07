<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Keys;

use InvalidArgumentException;

/** Trusted routing metadata, not a certificate or proof of key authenticity. */
final readonly class KeyDescriptor
{
    public function __construct(
        public string $id,
        public string $provider,
        public string $algorithm,
        public string $format,
    ) {
        foreach ([$id,$provider,$format] as $value) {
            if (!preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\z/',$value)) {
                throw new InvalidArgumentException('Invalid key descriptor');
            }
        }
        if (!in_array($algorithm,['ML-KEM-768','X-Wing','ML-DSA-65'],true)) {
            throw new InvalidArgumentException('Unsupported algorithm');
        }
    }
}
