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
 * Arithmetic for guess costs measured in bits. A piece costing b bits
 * represents 2^b guesses, so costs add where guess counts multiply.
 *
 * @internal
 */
final class BitArithmetic
{
    /** Euler–Mascheroni constant, used to approximate large harmonic numbers. */
    private const float EULER_GAMMA = 0.5772156649;

    /** Returns log2 of the binomial coefficient C(`$from`, `$chosen`), or INF if zero. */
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

    /** Returns log2(2^a + 2^b): the cost in bits of trying both alternatives. */
    public static function log2SumOfPowers(float $a, float $b): float
    {
        if ($a < $b) {
            [$a, $b] = [$b, $a];
        }
        return $a + log(num: 1 + 2.0 ** ($b - $a), base: 2);
    }

    /**
     * Overhead added to each piece smaller than the largest to account for the
     * attacker not knowing where pieces split: log2 of the harmonic number of
     * its guess count. An attacker enumerating pairs by product cost tries all
     * other splits of the same total first.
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

    /** Returns the harmonic number 1 + 1/2 + ... + 1/count. */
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
