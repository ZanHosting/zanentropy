<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function array_key_first;
use function array_map;
use function array_sum;
use function arsort;
use function count;
use function log;
use function max;
use function mb_str_split;
use function mb_strtolower;
use function min;
use function strtolower;

/**
 * Digits and symbols people write for letters ("p4ssw0rd"), and what
 * writing them costs. The prices are measured rank shifts: how far down
 * the list of leaked passwords swapping every letter of a kind one way,
 * or only the first of several, moves common words. People swap look-
 * alikes far less often than cracking folklore says, so a kind costs 9 to
 * 14 bits; values near 19 are bounds, since such forms are mostly not in
 * the list at all.
 */
final class LookAlikes
{
    /** @var array<int|string, list<string>> The letters each look-alike can stand for (a digit's key is an integer). */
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

    /** @var array<string, int> How many look-alikes each letter has. */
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

    /** @var array<string, array<int|string, float>> Every letter of the kind swapped this way. */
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

    /** @var array<string, array<int|string, float>> Only the first of several such letters swapped. */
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

    /** A swap nobody measured: dearer than every measured one. */
    private const float UNMEASURED_SWAP = 19.5;

    /** A second kind of letter swapped as well: two kinds measured 16.60 and every kind 16.68, against about 13.5 for the dearer one alone. */
    private const float MORE_KINDS_BITS = 3.0;

    /**
     * The price of the look-alikes in `$typed`, read as the lower-case
     * letters `$letters` (one for each typed character). For each kind of
     * letter swapped: every one of it swapped one way costs its measured
     * price; only some of them, or two different look-alikes, cost the
     * first-only price, which ones, and a bit for each further look-alike.
     * The dearest kind is charged, plus a little when more than one kind
     * is swapped. An attacker can instead try every look-alike form of
     * the word, one bit and log2(1 + look-alikes) a letter; the cheaper
     * is charged.
     *
     * @param list<string> $typed
     * @param list<string> $letters
     */
    public static function price(array $typed, array $letters): float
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
     * Every look-alike in `$characters` read back as its letter, case
     * kept: for one that can stand for two letters, the one `$choice`
     * picks (0 the first, 1 the second), the same everywhere. Returns the
     * characters, the price of the rule and how many were read back. When
     * every letter of a kind was written the same way everywhere, the
     * rule is "these kinds of letter were swapped", which an attacker who
     * tries every rule reaches within 1 + Σ log2(1 + look-alikes) bits.
     *
     * @param list<string> $characters
     * @param array<int|string, int> $choice
     *
     * @return array{list<string>, float, int}
     */
    public static function undoEverywhere(
        array $characters,
        array $choice = [],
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
     * `$characters` in lower case with every look-alike read back as the
     * first letter it stands for, how many were read back, and their
     * price.
     *
     * @param list<string> $characters
     *
     * @return array{string, int, float}
     */
    public static function undoneInLowerCase(array $characters): array
    {
        $lowered = '';
        $readBack = 0;
        foreach ($characters as $character) {
            if (isset(self::LETTERS_FOR[$character])) {
                $lowered .= self::LETTERS_FOR[$character][0];
                $readBack++;
            } else {
                $lowered .= mb_strtolower(string: $character);
            }
        }
        $bits = $readBack > 0
            ? self::price(
                typed: $characters,
                letters: mb_str_split(string: $lowered),
            ) : 0.0;
        return [$lowered, $readBack, $bits];
    }
}
