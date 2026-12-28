<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\FigureBasis;

/**
 * Single benchmark or estimate figure used to compute attack rates, along with its source.
 *
 * @internal
 */
final readonly class AttackFigure
{
    /**
     * @param string $name Metric name, such as `sha256` (guesses/sec), `bcrypt_cost5`, `bandwidth` (bytes/sec), or `memory` (bytes).
     * @param float $value Numeric value.
     * @param FigureBasis $basis Whether this figure was measured, scaled, or estimated.
     * @param string $source Origin of the figure (published benchmark, specification, or internal measurement).
     * @param ?string $sourceUrl Public source URL, if available.
     * @param string $date Publication or calculation date in ISO 8601 format.
     * @param ?string $note Additional notes on how the figure was derived.
     */
    public function __construct(
        public string $name,
        public float $value,
        public FigureBasis $basis,
        public string $source,
        public ?string $sourceUrl,
        public string $date,
        public ?string $note,
    ) {}
}
