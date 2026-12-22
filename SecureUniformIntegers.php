<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use Random\Engine\Secure;
use Random\Randomizer;
use ZanHosting\ZanEntropy\_interface\UniformIntegerSource;

/**
 * The operating system's secure random source, through PHP's Randomizer,
 * which draws whole machine words and rejects those past the largest
 * multiple of the count, so no value is favoured.
 */
final readonly class SecureUniformIntegers implements UniformIntegerSource
{
    private Randomizer $randomizer;

    public function __construct()
    {
        $this->randomizer = new Randomizer(engine: new Secure());
    }

    public function below(int $count): int
    {
        return $this->randomizer->getInt(min: 0, max: $count - 1);
    }
}
