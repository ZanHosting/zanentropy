<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthGate;

/** Where a gate starts for one storage and attacker, in bits. */
final readonly class GateThreshold
{
    public function __construct(
        public StrengthGate $gate,
        public float $fromBits,
    ) {}
}
