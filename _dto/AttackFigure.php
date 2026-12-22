<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\FigureBasis;

/** One figure of the attack rates, with where it comes from. */
final readonly class AttackFigure
{
    /**
     * @param string $name The figure, such as `sha256` (guesses a second), `bcrypt_cost5`, `bandwidth` (bytes a second) or `memory` (bytes).
     * @param float $value Its value.
     * @param FigureBasis $basis Whether it was measured, scaled or estimated.
     * @param string $source What it comes from: a published run, a specification or our own measurement.
     * @param ?string $sourceUrl Where that is published, when it is.
     * @param string $date The day the figure was published or worked out, as ISO 8601.
     * @param ?string $note How it was worked out, when that needs saying.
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
