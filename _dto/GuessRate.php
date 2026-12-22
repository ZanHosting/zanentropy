<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\GuessRateMethod;

/** How many guesses a second an attacker makes against a storage, and how that was reached. */
final readonly class GuessRate
{
    /** @param list<AttackFigure> $figures The figures the rate was worked out from. */
    public function __construct(
        public float $guessesPerSecond,
        public GuessRateMethod $method,
        public array $figures,
    ) {}
}
