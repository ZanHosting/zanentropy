<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/**
 * Size parameters for a generated passphrase: word count, whether a number is appended, and the exact resulting entropy in bits.
 *
 * @internal
 */
final readonly class PassphraseSize
{
    public function __construct(
        public int $words,
        public bool $withNumber,
        public float $exactBits,
    ) {}
}
