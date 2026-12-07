<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Simulation;

use InvalidArgumentException;

/** Educational simulation only. Never returns cryptographic key material. */
final class BB84
{
    public function run(int $qubits = 10000, int $interceptPercent = 0, int $noisePercent = 0): array
    {
        if ($qubits < 1 || $qubits > 1000000 || $interceptPercent < 0 || $interceptPercent > 100 || $noisePercent < 0 || $noisePercent > 100) {
            throw new InvalidArgumentException('Invalid simulation parameters');
        }
        $matched = $errors = 0;
        for ($i = 0; $i < $qubits; $i++) {
            $aliceBit = random_int(0, 1);
            $aliceBasis = random_int(0, 1);
            $bobBasis = random_int(0, 1);
            $bit = $aliceBit;
            $basis = $aliceBasis;
            if (random_int(1, 100) <= $interceptPercent) {
                $basis = random_int(0, 1);
                $bit = $basis === $aliceBasis ? $aliceBit : random_int(0, 1);
            }
            if ($aliceBasis !== $bobBasis) {
                continue;
            }
            $matched++;
            $received = $basis === $bobBasis ? $bit : random_int(0, 1);
            if (random_int(1, 100) <= $noisePercent) {
                $received ^= 1;
            }
            $errors += (int) ($received !== $aliceBit);
        }
        return ['transmitted_qubits' => $qubits, 'matching_bases' => $matched, 'errors' => $errors, 'qber' => $matched ? $errors / $matched : null];
    }
}
