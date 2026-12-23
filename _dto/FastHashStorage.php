<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\FastHash;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** Secret stored using an unparameterized fast hash (or plaintext, priced as the fastest attack option). */
final readonly class FastHashStorage implements PasswordStorage
{
    public function __construct(
        public FastHash $hash,
    ) {}
}
