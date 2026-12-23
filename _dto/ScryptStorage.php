<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/** Secret stored using scrypt with cost `N`, block size `r`, and parallelism `p`. */
final readonly class ScryptStorage implements PasswordStorage
{
    public function __construct(
        public int $costN,
        public int $blockSizeR,
        public int $parallelismP,
    ) {
        if ($costN < 2 || $blockSizeR < 1 || $parallelismP < 1) {
            throw new InvalidArgumentException(
                message: 'scrypt needs N of at least 2 and r and p of at least 1',
            );
        }
    }
}
