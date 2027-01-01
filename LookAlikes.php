<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function array_key_first;
use function array_map;
use function array_sum;
use function arsort;
use function count;
use function implode;
use function log;
use function max;
use function mb_strtolower;
use function min;
use function strtolower;

/**
 * Digits and symbols commonly substituted for letters ("p4ssw0rd") and their
 * measured cost. Prices are rank shifts on the leaked-password list: how far
 * down the list replacing every occurrence of a letter with the same symbol,
 * or only the first of several, moves common words. Leet substitutions occur
 * far less often than cracking folklore suggests (9 to 14 bits per kind);
 * values near 19 are lower bounds because those forms rarely appear at all.
 *
 * @internal
 */
final class LookAlikes
{
    /** @var array<int|string, list<string>> Letters each look-alike can represent (numeric digit keys are ints). */
    public const array LETTERS_FOR = [
        '4' => ['a'],
        '@' => ['a'],
        '8' => ['b'],
        '(' => ['c'],
        '{' => ['c'],
        '[' => ['c'],
        '<' => ['c'],
        '3' => ['e'],
        '6' => ['g', 'b'],
        '9' => ['g'],
        '#' => ['h'],
        '1' => ['i', 'l'],
        '!' => ['i'],
        '|' => ['i', 'l'],
        '0' => ['o'],
        '5' => ['s'],
        '$' => ['s'],
        '7' => ['t'],
        '+' => ['t'],
        '2' => ['z'],
    ];

    /** @var array<string, int> Number of look-alike substitutions available for each letter. */
    public const array COUNT_FOR_LETTER = [
        'a' => 2,
        'b' => 2,
        'c' => 4,
        'e' => 1,
        'g' => 2,
        'h' => 1,
        'i' => 3,
        'l' => 2,
        'o' => 1,
        's' => 2,
        't' => 2,
        'z' => 1,
    ];

    /** @var array<string, array<int|string, float>> Measured shift when every occurrence of a letter uses this look-alike. */
    private const array EVERY_ONE_SWAPPED = [
        'a' => ['4' => 13.8, '@' => 14.3],
        'b' => ['8' => 15.8, '6' => 17.3],
        'c' => ['(' => 19.1, '{' => 19.2, '[' => 19.2, '<' => 19.2],
        'e' => ['3' => 10.9],
        'g' => ['9' => 16.5, '6' => 16.4],
        'h' => ['#' => 18.9],
        'i' => ['1' => 10.2, '!' => 15.8, '|' => 19.2],
        'l' => ['1' => 12.9, '|' => 19.1],
        'o' => ['0' => 9.3],
        's' => ['5' => 13.2, '$' => 15.1],
        't' => ['7' => 16.4, '+' => 18.9],
        'z' => ['2' => 14.6],
    ];

    /** @var array<string, array<int|string, float>> Measured shift when only the first of several occurrences uses this look-alike. */
    private const array FIRST_ONE_SWAPPED = [
        'a' => ['4' => 15.0, '@' => 15.0],
        'b' => ['8' => 17.2, '6' => 18.5],
        'c' => ['(' => 19.4, '{' => 19.5, '[' => 19.5, '<' => 19.5],
        'e' => ['3' => 12.6],
        'g' => ['9' => 18.0, '6' => 17.6],
        'h' => ['#' => 18.6],
        'i' => ['1' => 11.8, '!' => 17.4, '|' => 19.2],
        'l' => ['1' => 16.2, '|' => 19.2],
        'o' => ['0' => 12.4],
        's' => ['5' => 16.4, '$' => 17.5],
        't' => ['7' => 18.1, '+' => 18.9],
        'z' => ['2' => 16.9],
    ];

    /** Fallback cost for unmeasured substitutions: higher than every measured shift. */
    private const float UNMEASURED_SWAP = 19.5;

    /** Penalty when a second letter kind is also substituted: two kinds measured 16.60 and all kinds 16.68, versus ~13.5 for the costlier kind alone. */
    private const float MORE_KINDS_BITS = 3.0;

    /**
     * Calculates the look-alike substitution cost in `$typed` decoded as
     * lowercase `$letters` (one per typed character). For each substituted
     * letter kind: replacing every occurrence with the same look-alike charges
     * its measured shift; partial replacement or mixing two look-alikes charges
     * the first-only shift, which positions were swapped, and one bit per extra
     * look-alike. Total cost is the costliest letter kind plus the multi-kind
     * penalty when more than one kind is swapped, capped at the brute-force cost
     * of trying every look-alike variant (1 bit + log2(1 + look-alikes) per
     * letter).
     *
     * @param list<string> $typed
     * @param list<string> $letters
     */
    public static function price(#[SensitiveParameter] array $typed, #[SensitiveParameter] array $letters): float
    {
        /** @var array<string, array{count: int, swaps: array<int|string, int>}> $kinds */
        $kinds = [];
        $everyForm = 1.0;
        foreach ($typed as $index => $character) {
            $letter = $letters[$index] ?? '';
            if (!isset(self::COUNT_FOR_LETTER[$letter])) {
                continue;
            }
            $everyForm += log(
                num: 1 + self::COUNT_FOR_LETTER[$letter],
                base: 2,
            );
            $kinds[$letter]['count'] = ($kinds[$letter]['count'] ?? 0) + 1;
            $kinds[$letter]['swaps'] ??= [];
            if (strtolower(string: $character) !== $letter) {
                $kinds[$letter]['swaps'][$character] = ($kinds[$letter]['swaps'][$character] ?? 0) + 1;
            }
        }
        $dearest = 0.0;
        $kindsSwapped = 0;
        foreach ($kinds as $letter => $kind) {
            $swaps = $kind['swaps'];
            if ($swaps === []) {
                continue;
            }
            $kindsSwapped++;
            $swapped = array_sum(array: $swaps);
            arsort(array: $swaps);
            $commonest = (string)array_key_first(array: $swaps);
            $everyOneSameWay =
                count(value: $swaps) === 1
                && $swapped
                    === $kind['count'];
            $furtherWays = count(value: $swaps) - 1;
            $cost = $everyOneSameWay
                ? self::EVERY_ONE_SWAPPED[$letter][$commonest]
                ?? self::UNMEASURED_SWAP
                : (
                    self::FIRST_ONE_SWAPPED[$letter][$commonest]
                    ?? self::UNMEASURED_SWAP
                )
                + $furtherWays
                + BitArithmetic::log2Choose(
                    from: $kind['count'],
                    chosen: $swapped,
                );
            $dearest = max($dearest, $cost);
        }
        if ($kindsSwapped === 0) {
            return 0.0;
        }
        return min(
            $dearest + ($kindsSwapped > 1 ? self::MORE_KINDS_BITS : 0.0),
            $everyForm,
        );
    }

    /**
     * Decodes every look-alike in `$characters` back to its underlying letter
     * while preserving case. For ambiguous symbols (two candidate letters),
     * `$choice` picks index 0 or 1 consistently everywhere. Returns the decoded
     * characters, rule cost, and count decoded. When every occurrence of a
     * letter kind maps the same way, the rule is simply "these kinds were
     * swapped," costing at most 1 + sum(log2(1 + look-alikes)) bits.
     *
     * @param list<string> $characters
     * @param array<int|string, int> $choice
     *
     * @return array{list<string>, float, int}
     */
    public static function undoEverywhere(
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array $choice = [],
    ): array {
        $letters = [];
        $readBack = 0;
        /** @var array<string, string> $howWritten */
        $howWritten = [];
        $consistent = true;
        foreach ($characters as $character) {
            if (isset(self::LETTERS_FOR[$character])) {
                $letter = self::LETTERS_FOR[$character][$choice[$character]
                    ?? 0];
                $readBack++;
                $how = $character;
            } else {
                $letter = $character;
                $how = '';
            }
            $lower = strtolower(string: $letter);
            if (isset(self::COUNT_FOR_LETTER[$lower])) {
                if (
                    isset($howWritten[$lower])
                    && $howWritten[$lower]
                        !== $how
                ) {
                    $consistent = false;
                }
                $howWritten[$lower] = $how;
            }
            $letters[] = $letter;
        }
        if ($readBack === 0) {
            return [$characters, 0.0, 0];
        }
        $bits = self::price(
            typed: $characters,
            letters: array_map(callback: strtolower(...), array: $letters),
        );
        if ($consistent) {
            $rule = 1.0;
            foreach ($howWritten as $letter => $_) {
                $rule += log(num: 1 + self::COUNT_FOR_LETTER[$letter], base: 2);
            }
            $bits = min($bits, $rule);
        }
        return [$letters, $bits, $readBack];
    }

    /**
     * Lowercases `$characters` and decodes each look-alike to its primary
     * candidate letter, returning the decoded string, replacement count, and
     * substitution cost.
     *
     * @param list<string> $characters
     *
     * @return array{string, int, float}
     */
    public static function undoneInLowerCase(#[SensitiveParameter] array $characters): array
    {
        $lowered = [];
        $readBack = 0;
        foreach ($characters as $character) {
            if (isset(self::LETTERS_FOR[$character])) {
                $lowered[] = self::LETTERS_FOR[$character][0];
                $readBack++;
            } else {
                $lowered[] = mb_strtolower(string: $character);
            }
        }
        $bits = $readBack > 0
            ? self::price(
                typed: $characters,
                letters: $lowered,
            ) : 0.0;
        return [implode(separator: '', array: $lowered), $readBack, $bits];
    }
}
