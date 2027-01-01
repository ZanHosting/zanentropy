<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function count;
use function log;
use function mb_strtolower;
use function mb_strtoupper;
use function min;
use function preg_match;
use function round;

/**
 * Handles runs of letters in non-Latin scripts for which this package has no
 * word list (e.g., "котик", "كلمةالسر", "パスワード"). In leaked-password lists
 * such strings are far more likely to be real words than random characters, so
 * each run is priced as a word of equivalent length in an unlisted language: the
 * cost of choosing the script plus the median measured cost of English words of
 * that length (`PatternPriceFile::WORD_OF_LETTERS`), counting Japanese kana as
 * two letters and Han/Hangul characters as three. Random runs in those scripts
 * are therefore rated conservatively lower because the estimator cannot tell
 * them apart from words.
 *
 * @internal
 */
final class OtherScriptPieceFinder
{
    /** Supported scripts paired with how many Latin letters each character counts as. */
    private const array SCRIPTS = [
        'Cyrillic' => 1,
        'Greek' => 1,
        'Arabic' => 1,
        'Hebrew' => 1,
        'Armenian' => 1,
        'Georgian' => 1,
        'Thai' => 1,
        'Devanagari' => 1,
        'Bengali' => 1,
        'Tamil' => 1,
        'Hiragana' => 2,
        'Katakana' => 2,
        'Hangul' => 3,
        'Han' => 3,
    ];
    /** Maximum equivalent word length priced. */
    private const int LONGEST_PRICED = 24;

    /**
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function words(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $length = count(value: $characters);
        $scriptChoiceBits = log(num: count(value: self::SCRIPTS), base: 2);
        $begin = 0;
        while ($begin < $length) {
            $script = self::scriptOf(character: $characters[$begin]);
            if ($script === null) {
                $begin++;
                continue;
            }
            $end = $begin + 1;
            // Japanese mixes its two kana and Han in one word; any other script keeps to itself.
            while (
                $end < $length
                && self::sameWord(
                    script: $script,
                    next: self::scriptOf(character: $characters[$end]),
                )
            ) {
                $end++;
            }
            $letters = 0;
            $capitals = 0;
            $firstIsCapital = false;
            for ($at = $begin; $at < $end; $at++) {
                $letters += self::SCRIPTS[self::scriptOf(
                    character: $characters[$at],
                ) ?? $script];
                $character = $characters[$at];
                if (
                    mb_strtoupper(string: $character) === $character
                    && mb_strtolower(string: $character) !== $character
                ) {
                    $capitals++;
                    $firstIsCapital = $firstIsCapital || $at === $begin;
                }
            }
            $wordBits = $files->patternPrices->bits(
                key: PatternPriceFile::WORD_OF_LETTERS
                    . min(
                        $letters,
                        self::LONGEST_PRICED,
                    ),
            );
            if ($wordBits !== null) {
                $pattern = match (true) {
                    $capitals === 0 => CapitalPattern::LOWER_CASE,
                    $capitals === $end - $begin
                        && $capitals
                            >= 2
                        => CapitalPattern::ALL_LETTERS,
                    $capitals === 1
                        && $firstIsCapital
                        => CapitalPattern::FIRST_LETTER,
                    default => CapitalPattern::OTHER,
                };
                $capitalBits = CapitalLetters::bits(
                    pattern: $pattern,
                    letters: $end - $begin,
                    capitals: $capitals,
                );
                $pieces[$end][] = new CandidatePiece(
                    begin: $begin,
                    end: $end,
                    kind: PieceKind::WORD_IN_OTHER_SCRIPT,
                    text: null,
                    bits: $scriptChoiceBits + $wordBits + $capitalBits,
                    capitals: $pattern,
                    capitalBits: round(num: $capitalBits, precision: 2),
                );
            }
            $begin = $end;
        }
    }

    /** The script of `$character` when it is a letter of one read here, or null. */
    private static function scriptOf(#[SensitiveParameter] string $character): ?string
    {
        if (
            preg_match(pattern: '/^\p{L}\p{M}*$/u', subject: $character)
            !== 1
        ) {
            return null;
        }
        foreach (self::SCRIPTS as $script => $_) {
            if (
                preg_match(
                    pattern: '/^\p{' . $script . '}/u',
                    subject: $character,
                ) === 1
            ) {
                return $script;
            }
        }
        return null;
    }

    private static function sameWord(string $script, ?string $next): bool
    {
        if ($next === null) {
            return false;
        }
        $japanese = ['Hiragana' => true, 'Katakana' => true, 'Han' => true];
        return (
            $next === $script
                || (isset($japanese[$script]) && isset($japanese[$next]))
        );
    }
}
