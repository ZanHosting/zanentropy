<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use function min;
use function str_repeat;
use function substr;

/**
 * What capitals cost. Each price is a measured rank shift: how many bits
 * further down the list of leaked passwords that form moves 3,000 common
 * words and names. A word's own shares of its forms (from the words file)
 * are share costs, and a share cost times its measured ratio is the rank
 * shift. Any pattern can also be had by trying every capital form of the
 * letters, one bit a letter and one more.
 */
final class CapitalLetters
{
    private const float CAPITAL_FIRST_SHIFT = 5.05;
    private const float ALL_CAPITALS_SHIFT = 7.65;
    private const float ALL_BUT_FIRST_SHIFT = 14.43;
    private const float LAST_LETTER_SHIFT = 14.84;
    private const float ALTERNATING_SHIFT = 16.81;
    /** A word's own share cost of the capital-first form, times this, is its rank shift (measured 5.05 / 3.12). */
    private const float CAPITAL_FIRST_RATIO = 1.62;
    /** The same for all capitals (measured 7.65 / 4.48). */
    private const float ALL_CAPITALS_RATIO = 1.71;
    /** Some other choice: one capital inside costs 16.99 at a given place, less log2 of its 4.5 places. */
    private const float OTHER_PATTERN_BITS = 14.8;

    /**
     * The pattern of capitals in `$characters`, with how many ASCII letters
     * it has and how many of them are capitals.
     *
     * @param list<string> $characters
     *
     * @return array{CapitalPattern, int, int}
     */
    public static function pattern(array $characters): array
    {
        $letters = 0;
        $capitals = 0;
        $firstIsCapital = false;
        $first = true;
        foreach ($characters as $character) {
            $class = CharacterClass::of(character: $character);
            if (
                $class === CharacterClass::LOWER_CASE
                || $class
                    === CharacterClass::CAPITAL
            ) {
                $letters++;
                if ($class === CharacterClass::CAPITAL) {
                    $capitals++;
                    if ($first) {
                        $firstIsCapital = true;
                    }
                }
                $first = false;
            }
        }
        if ($capitals === 0) {
            return [CapitalPattern::LOWER_CASE, $letters, $capitals];
        }
        if ($capitals === $letters && $letters >= 2) {
            return [CapitalPattern::ALL_LETTERS, $letters, $capitals];
        }
        $startsWithCapital =
            $capitals === 1
            && $firstIsCapital
            && CharacterClass::of(character: $characters[0])
                === CharacterClass::CAPITAL;
        if ($startsWithCapital) {
            return [CapitalPattern::FIRST_LETTER, $letters, $capitals];
        }
        $shape = '';
        foreach ($characters as $character) {
            $class = CharacterClass::of(character: $character);
            if ($class === CharacterClass::LOWER_CASE) {
                $shape .= 'l';
            } elseif ($class === CharacterClass::CAPITAL) {
                $shape .= 'U';
            }
        }
        if (
            $letters >= 3
            && $shape
                === 'l'
                    . str_repeat(
                        string: 'U',
                        times: $letters - 1,
                    )
        ) {
            return [CapitalPattern::ALL_BUT_FIRST, $letters, $capitals];
        }
        if ($letters >= 3 && $capitals === 1 && $shape[$letters - 1] === 'U') {
            return [CapitalPattern::LAST_LETTER, $letters, $capitals];
        }
        $alternates =
            $letters >= 4
            && (
                $shape === substr(
                    string: str_repeat(
                        string: 'Ul',
                        times: $letters,
                    ),
                    offset: 0,
                    length: $letters,
                )
                || $shape === substr(
                    string: str_repeat(
                        string: 'lU',
                        times: $letters,
                    ),
                    offset: 0,
                    length: $letters,
                )
            );
        return [
            $alternates
                ? CapitalPattern::ALTERNATING
                : CapitalPattern::OTHER,
            $letters,
            $capitals,
        ];
    }

    /**
     * The bits of a pattern of capitals over `$letters` letters of which
     * `$capitals` are capitals. `$capitalFirstShare` and
     * `$allCapitalsShare` are the word's own share costs of those forms,
     * when the piece is a word that has them.
     */
    public static function bits(
        CapitalPattern $pattern,
        int $letters,
        int $capitals,
        ?float $capitalFirstShare = null,
        ?float $allCapitalsShare = null,
    ): float {
        return match ($pattern) {
            CapitalPattern::LOWER_CASE => 0.0,
            CapitalPattern::FIRST_LETTER => $capitalFirstShare === null
                ? self::CAPITAL_FIRST_SHIFT
                : $capitalFirstShare
                    * self::CAPITAL_FIRST_RATIO,
            CapitalPattern::ALL_LETTERS => $allCapitalsShare === null
                ? self::ALL_CAPITALS_SHIFT
                : $allCapitalsShare
                    * self::ALL_CAPITALS_RATIO,
            CapitalPattern::ALL_BUT_FIRST => min(
                self::ALL_BUT_FIRST_SHIFT,
                $letters + 1.0,
            ),
            CapitalPattern::LAST_LETTER => min(
                self::LAST_LETTER_SHIFT,
                $letters + 1.0,
            ),
            CapitalPattern::ALTERNATING => min(
                self::ALTERNATING_SHIFT,
                $letters + 1.0,
            ),
            CapitalPattern::OTHER => min(
                self::OTHER_PATTERN_BITS
                    + BitArithmetic::log2Choose(
                        from: $letters,
                        chosen: $capitals,
                    ),
                $letters + 1.0,
            ),
        };
    }
}
