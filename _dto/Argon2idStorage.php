<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** A secret stored under Argon2id with its memory in KiB, its passes and its lanes. */
final readonly class Argon2idStorage implements PasswordStorage
{
    public function __construct(
        public int $memoryKib,
        public int $passes,
        public int $lanes,
    ) {
        if ($memoryKib < 8 || $passes < 1 || $lanes < 1) {
            throw new InvalidArgumentException(
                message: 'Argon2id needs at least 8 KiB of memory, one pass and one lane',
            );
        }
    }
}
