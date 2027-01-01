<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function ord;
use function strlen;

/**
 * Classifies a character as a bit flag so a run's character classes combine
 * into a single bitmask: lowercase, uppercase, digit, ASCII symbol/space, or other.
 *
 * @internal
 */
final class CharacterClass
{
    public const int LOWER_CASE = 1;
    public const int CAPITAL = 2;
    public const int DIGIT = 4;
    public const int SYMBOL = 8;
    public const int OTHER = 16;

    /** Returns the class bit for `$character` (which may be multi-byte). */
    public static function of(#[SensitiveParameter] string $character): int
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

    /** Returns the alphabet size an attacker counts for this character class. */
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
