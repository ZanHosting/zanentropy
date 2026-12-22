<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/** How large a passphrase is: its words, whether it has a number, and the exact bits that gives. */
final readonly class PassphraseSize
{
    public function __construct(
        public int $words,
        public bool $withNumber,
        public float $exactBits,
    ) {}
}
