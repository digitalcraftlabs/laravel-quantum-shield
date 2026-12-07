<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Tests;
use DigitalCraftLabs\QuantumShield\Simulation\BB84;
use PHPUnit\Framework\TestCase;

final class BB84Test extends TestCase
{
    public function testIdealChannelHasNoErrors(): void
    {
        $result = (new BB84())->run(1000);
        self::assertSame(0, $result['errors']);
        self::assertSame(1000, $result['transmitted_qubits']);
        self::assertArrayNotHasKey('key', $result);
    }
}
