<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\FastHash;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** A secret stored under a fast hash with no parameters (or under none, priced as the fastest an attacker would try). */
final readonly class FastHashStorage implements PasswordStorage
{
    public function __construct(
        public FastHash $hash,
    ) {}
}
