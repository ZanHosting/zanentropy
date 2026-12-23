<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** Secret stored using PBKDF2 with HMAC-SHA256 and the specified iteration count. */
final readonly class Pbkdf2Sha256Storage implements PasswordStorage
{
    public function __construct(
        public int $iterations,
    ) {
        if ($iterations < 1) {
            throw new InvalidArgumentException(
                message: 'PBKDF2 has at least one iteration',
            );
        }
    }
}
