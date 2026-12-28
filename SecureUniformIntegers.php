<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use Random\Engine\Secure;
use Random\Randomizer;
use ZanHosting\ZanEntropy\_interface\UniformIntegerSource;

/**
 * Operating-system CSPRNG wrapper backed by PHP's `Randomizer`, which uses
 * rejection sampling to avoid modulo bias.
 *
 * @internal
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
