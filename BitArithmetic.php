<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function floor;
use function log;
use function max;
use function min;
use const INF;
use const M_LN2;

/**
 * The arithmetic of costs in bits. A piece of b bits stands for 2^b
 * guesses, so costs add where guesses multiply.
 */
final class BitArithmetic
{
    /** Euler's constant, for the harmonic number of a large count. */
    private const float EULER_GAMMA = 0.5772156649;

    /** log2 of the number of ways to choose `$chosen` of `$from`; infinite when there is none. */
    public static function log2Choose(int $from, int $chosen): float
    {
        if ($chosen < 0 || $chosen > $from) {
            return INF;
        }
        $chosen = min($chosen, $from - $chosen);
        $bits = 0.0;
        for ($step = 1; $step <= $chosen; $step++) {
            $bits += log(num: ($from - $chosen + $step) / $step, base: 2);
        }
        return $bits;
    }

    /** log2(2^a + 2^b): the bits of trying every guess of two kinds. */
    public static function log2SumOfPowers(float $a, float $b): float
    {
        if ($a < $b) {
            [$a, $b] = [$b, $a];
        }
        return $a + log(num: 1 + 2.0 ** ($b - $a), base: 2);
    }

    /**
     * What a piece that is not the largest adds for the attacker not
     * knowing where the pieces divide: log2 of the harmonic number of its
     * guesses. An attacker who tries pairs in order of the product of
     * their guesses tries every other split of the same total first.
     */
    public static function splitBits(float $bits): float
    {
        if ($bits <= 0.0) {
            return 0.0;
        }
        $guesses = 2.0 ** $bits;
        $harmonic = $bits < 20
            ? self::harmonic(count: $guesses)
            : ($bits * M_LN2)
            + self::EULER_GAMMA;
        return log(num: $harmonic, base: 2);
    }

    /** The harmonic number of a count: 1 + 1/2 + ... + 1/count. */
    private static function harmonic(float $count): float
    {
        if ($count < 50) {
            $sum = 0.0;
            for ($term = 1; $term <= (int)floor(num: $count); $term++) {
                $sum += 1 / $term;
            }
            return max(1.0, $sum);
        }
        return log(num: $count) + self::EULER_GAMMA + (1 / (2 * $count));
    }
}
