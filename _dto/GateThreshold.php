<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthGate;

/**
 * Minimum entropy (in bits) required to pass a gate for a given storage and attacker model.
 *
 * @internal
 */
final readonly class GateThreshold
{
    public function __construct(
        public StrengthGate $gate,
        public float $fromBits,
    ) {}
}
