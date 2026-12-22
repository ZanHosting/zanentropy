<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function strlen;

/**
 * The class of one character, as a bit so that a run's classes can be
 * joined into one mask: a small letter, a capital, a digit, an ASCII
 * symbol or space, or anything else.
 */
final class CharacterClass
{
    public const int LOWER_CASE = 1;
    public const int CAPITAL = 2;
    public const int DIGIT = 4;
    public const int SYMBOL = 8;
    public const int OTHER = 16;

    /** The class of `$character`, one character (perhaps of several bytes). */
    public static function of(string $character): int
    {
        if (strlen(string: $character) > 1) {
            return self::OTHER;
        }
        $code = ord(character: $character);
        if ($code >= 97 && $code <= 122) {
            return self::LOWER_CASE;
        }
        if ($code >= 65 && $code <= 90) {
            return self::CAPITAL;
        }
        if ($code >= 48 && $code <= 57) {
            return self::DIGIT;
        }
        if ($code >= 32 && $code <= 126) {
            return self::SYMBOL;
        }
        return self::OTHER;
    }

    /** How many characters an attacker counts for a class. */
    public static function size(int $class): int
    {
        return match ($class) {
            self::LOWER_CASE, self::CAPITAL => 26,
            self::DIGIT => 10,
            self::SYMBOL => 33,
            default => 64,
        };
    }
}
