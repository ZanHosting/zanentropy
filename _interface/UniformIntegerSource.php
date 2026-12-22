<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_interface;

/**
 * Where the generator's choices come from: each an integer from 0 to
 * one less than the count, every one equally likely. The generator's bits
 * are exact only when it is.
 */
interface UniformIntegerSource
{
    /** An integer from 0 to `$count` - 1, each equally likely. */
    public function below(int $count): int;
}
