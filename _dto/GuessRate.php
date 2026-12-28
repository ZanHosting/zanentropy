<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\GuessRateMethod;

/**
 * Estimated guesses per second an attacker can make against a storage configuration, and how that rate was derived.
 *
 * @internal
 */
final readonly class GuessRate
{
    /** @param list<AttackFigure> $figures Source figures used to calculate the rate. */
    public function __construct(
        public float $guessesPerSecond,
        public GuessRateMethod $method,
        public array $figures,
    ) {}
}
