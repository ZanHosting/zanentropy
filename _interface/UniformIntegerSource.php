<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_interface;

/**
 * Uniform random integer source used by the generator. Each draw must be
 * equally likely in `[0, $count - 1]` for the reported bit entropy to be exact.
 *
 * @internal
 */
interface UniformIntegerSource
{
    /** Returns a uniformly random integer from 0 to `$count - 1`. */
    public function below(int $count): int;
}
