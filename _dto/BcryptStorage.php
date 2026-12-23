<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** Secret stored using bcrypt at cost factor 4–31 (each increment doubles the work). */
final readonly class BcryptStorage implements PasswordStorage
{
    public function __construct(
        public int $cost,
    ) {
        if ($cost < 4 || $cost > 31) {
            throw new InvalidArgumentException(
                message: 'bcrypt cost is 4 to 31',
            );
        }
    }
}
