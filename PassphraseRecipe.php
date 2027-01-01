<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function array_column;
use function array_fill;
use function array_filter;
use function array_map;
use function count;
use function ctype_digit;
use function ctype_lower;
use function explode;
use function implode;
use function log;
use function min;
use function preg_match;
use function preg_replace;
use function str_contains;
use function strlen;
use function strtolower;
use function strtoupper;
use function substr;
use function ucfirst;
use const INF;

/**
 * Generator's passphrase recipe and parser for strings that match it: 2 to 10
 * words from the passphrase list, joined by one of eight symbols, optionally
 * with a number from 0 to 99 on one word, and optionally capitalized. Any
 * matching string is priced as an attacker who knows the recipe would: by its
 * rank among all variants no larger than its own.
 *
 * @internal
 */
final class PassphraseRecipe
{
    /** @var list<string> The symbols the generator joins words with. */
    public const array SEPARATORS = ['-', '.', '_', '!', '@', '#', '+', '='];
    /** The numbers the generator adds, 0 to 99, written without a leading zero. */
    public const int NUMBER_VALUES = 100;
    /** The longest string with no separator split into words. */
    private const int LONGEST_UNSEPARATED = 120;
    /** The longest word looked for in a string with no separator. */
    private const int LONGEST_WORD = 12;

    /** The exact bits of a phrase of `$words` words from `$listSize`, joined by one of the separators, with a number or without. */
    public static function bits(
        int $listSize,
        int $words,
        bool $withNumber,
    ): float {
        return (
            ($words * log(num: $listSize, base: 2))
                + log(
                    num: count(
                        value: self::SEPARATORS,
                    ),
                    base: 2,
                )
                + (
                    $withNumber
                        ? log(num: self::NUMBER_VALUES * $words, base: 2)
                        : 0.0
                )
        );
    }

    /**
     * `$text` read as a phrase of the recipe, as its bits and pieces, or
     * null when the recipe cannot make it. A person may type the words with
     * a space between, so the space is a ninth separator here.
     *
     * @return ?array{float, list<CandidatePiece>}
     */
    public static function read(
        WordAndNameTrie $words,
        #[SensitiveParameter] string $text,
    ): ?array {
        if (
            $text === ''
            || preg_match(
                pattern: '/[^\x20-\x7e]/',
                subject: $text,
            )
        ) {
            return null;
        }
        $listSize = $words->passphraseWords;
        if ($listSize < 2) {
            return null;
        }
        $wordBits = log(num: $listSize, base: 2);
        $separators = [...self::SEPARATORS, ' '];
        $separatorBits = log(num: count(value: $separators), base: 2);
        $lower = strtolower(string: $text);
        $best = null;
        foreach (['', ...$separators] as $separator) {
            if (
                $separator !== ''
                && !str_contains(
                    haystack: $text,
                    needle: $separator,
                )
            ) {
                continue;
            }
            $parts = $separator === ''
                ? self::splitUnseparated(
                    words: $words,
                    text: $lower,
                )
                : self::separatedParts(
                    words: $words,
                    parts: explode(
                        separator: $separator,
                        string: $lower,
                    ),
                );
            if ($parts === null) {
                continue;
            }
            $wordCount = count(value: $parts);
            $numbers = count(
                value: array_filter(
                    array: $parts,
                    callback: static fn(#[SensitiveParameter] array $part): bool => $part[1] !== '',
                ),
            );
            if (
                $wordCount < ZanEntropy::FEWEST_PASSPHRASE_WORDS
                || $wordCount > ZanEntropy::MOST_PASSPHRASE_WORDS
                || $numbers > 1
            ) {
                continue;
            }
            $capitals = PassphraseCapitals::NONE;
            if ($lower !== $text) {
                $plain = array_column(array: $parts, column_key: 0);
                $letters = preg_replace(
                    pattern: '/[^A-Za-z]+/',
                    replacement: '',
                    subject: $text,
                );
                $capitals = match ($letters) {
                    implode(
                        separator: '',
                        array: array_map(
                            callback: ucfirst(...),
                            array: $plain,
                        ),
                    )
                        => PassphraseCapitals::EACH_WORD,
                    strtoupper(
                        string: implode(separator: '', array: $plain),
                    )
                        => PassphraseCapitals::ALL_LETTERS,
                    ucfirst(
                        string: implode(separator: '', array: $plain),
                    )
                        => PassphraseCapitals::FIRST_WORD,
                    default => null,
                };
                if ($capitals === null) {
                    continue;
                }
            }
            $own =
                ($wordCount * $wordBits)
                + (
                    $separator !== ''
                        ? $separatorBits
                        : 0
                )
                + (
                    $numbers > 0
                        ? log(
                            num: self::NUMBER_VALUES * $wordCount,
                            base: 2,
                        ) : 0
                );
            // The attacker who knows the recipe tries every variant no larger than this one first.
            $place = -INF;
            for (
                $variantWords = ZanEntropy::FEWEST_PASSPHRASE_WORDS;
                $variantWords <= ZanEntropy::MOST_PASSPHRASE_WORDS;
                $variantWords++
            ) {
                foreach ([false, true] as $hasSeparator) {
                    foreach ([false, true] as $hasNumber) {
                        $variant =
                            ($variantWords * $wordBits)
                            + (
                                $hasSeparator
                                    ? $separatorBits
                                    : 0
                            )
                            + (
                                $hasNumber
                                    ? log(
                                        num: self::NUMBER_VALUES * $variantWords,
                                        base: 2,
                                    ) : 0
                            );
                        if ($variant <= $own + 1e-9) {
                            $place = $place === -INF
                                ? $variant
                                : BitArithmetic::log2SumOfPowers(
                                    a: $place,
                                    b: $variant,
                                );
                        }
                    }
                }
            }
            if ($best === null || $place < $best[0]) {
                $best = [$place, $parts, $separator, $own, $capitals];
            }
        }
        if ($best === null) {
            return null;
        }
        [$place, $parts, $separator, $own, $capitals] = $best;
        $length = strlen(string: $text);
        $pieces = [];
        foreach ($parts as $index => [$word, $number]) {
            $pieces[] = new CandidatePiece(
                begin: 0,
                end: $length,
                kind: PieceKind::PASSPHRASE_WORD,
                text: $word,
                bits: $wordBits,
                passphraseListSize: $listSize,
            );
            if ($number !== '') {
                $pieces[] = new CandidatePiece(
                    begin: 0,
                    end: $length,
                    kind: PieceKind::PASSPHRASE_NUMBER,
                    text: $number,
                    bits: log(
                        num: self::NUMBER_VALUES * count(value: $parts),
                        base: 2,
                    ),
                );
            }
            if ($separator !== '' && $index === 0) {
                $pieces[] = new CandidatePiece(
                    begin: 0,
                    end: $length,
                    kind: PieceKind::PASSPHRASE_SEPARATOR,
                    text: $separator,
                    bits: $separatorBits,
                );
            }
        }
        if ($capitals !== PassphraseCapitals::NONE) {
            $pieces[] = new CandidatePiece(
                begin: 0,
                end: $length,
                kind: PieceKind::PASSPHRASE_CAPITALS,
                text: '',
                bits: 0.0,
                passphraseCapitals: $capitals,
            );
        }
        $pieces[] = new CandidatePiece(
            begin: 0,
            end: $length,
            kind: PieceKind::SMALLER_RECIPES_TRIED_FIRST,
            text: '',
            bits: $place - $own,
        );
        return [$place, $pieces];
    }

    /**
     * Parts of a phrase split at its separator, each a passphrase word and
     * perhaps a number, or null when one is not.
     *
     * @param list<string> $parts
     *
     * @return ?list<array{string, string}>
     */
    private static function separatedParts(
        WordAndNameTrie $words,
        #[SensitiveParameter] array $parts,
    ): ?array {
        $read = [];
        foreach ($parts as $part) {
            if (!preg_match(
                pattern: '/^([a-z]+)(0|[1-9][0-9]?)?$/',
                subject: $part,
                matches: $match,
            )) {
                return null;
            }
            $record = $words->wordRecord(key: $match[1]);
            if (
                $record === null
                || !($record[0] & WordAndNameTrie::IN_PASSPHRASE_LIST)
            ) {
                return null;
            }
            $read[] = [$match[1], $match[2] ?? ''];
        }
        return $read;
    }

    /**
     * A string with no separator split into the fewest passphrase words,
     * each perhaps followed by a number, or null when it cannot be.
     *
     * @return ?list<array{string, string}>
     */
    private static function splitUnseparated(
        WordAndNameTrie $words,
        #[SensitiveParameter] string $text,
    ): ?array {
        $length = strlen(string: $text);
        if (
            $length > self::LONGEST_UNSEPARATED
            || !preg_match(
                pattern: '/^[a-z0-9]+$/',
                subject: $text,
            )
        ) {
            return null;
        }
        /** @var list<?list<array{string, string}>> $best The fewest parts that make the first n characters. */
        $best = array_fill(start_index: 0, count: $length + 1, value: null);
        $best[0] = [];
        for ($begin = 0; $begin < $length; $begin++) {
            if ($best[$begin] === null) {
                continue;
            }
            for ($wordLength = 3; $wordLength <= min(self::LONGEST_WORD, $length - $begin); $wordLength++) {
                $word = substr(
                    string: $text,
                    offset: $begin,
                    length: $wordLength,
                );
                if (!ctype_lower(text: $word)) {
                    break;
                }
                $record = $words->wordRecord(key: $word);
                if (
                    $record === null
                    || !($record[0] & WordAndNameTrie::IS_PREFIX)
                ) {
                    break;
                }
                if (!($record[0] & WordAndNameTrie::IN_PASSPHRASE_LIST)) {
                    continue;
                }
                $end = $begin + $wordLength;
                $endings = [[$end, '']];
                if ($end < $length && ctype_digit(text: $text[$end])) {
                    $endings[] = [$end + 1, $text[$end]];
                    if (
                        $text[$end] !== '0'
                        && $end + 1 < $length
                        && ctype_digit(text: $text[$end + 1])
                    ) {
                        $endings[] = [
                            $end + 2,
                            substr(string: $text, offset: $end, length: 2),
                        ];
                    }
                }
                foreach ($endings as [$after, $number]) {
                    $parts = $best[$begin];
                    $parts[] = [$word, $number];
                    if (
                        $best[$after] === null
                        || count(value: $parts) < count(
                            value: $best[$after],
                        )
                    ) {
                        $best[$after] = $parts;
                    }
                }
            }
        }
        return $best[$length];
    }
}
