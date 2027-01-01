<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function array_pop;
use function array_slice;
use function count;
use function mb_check_encoding;
use function mb_strcut;
use function preg_split;
use function str_split;
use function strlen;
use function substr;
use const PREG_SPLIT_DELIM_CAPTURE;
use const PREG_SPLIT_NO_EMPTY;

/**
 * Splits strings into grapheme characters as counted by the entropy estimator.
 *
 * @internal
 */
final class Characters
{
    /**
     * The most bytes split into graphemes. One grapheme can hold any number of
     * accents, so a limit on characters alone doesn't limit the work. Ordinary
     * sentences stay under it: Hindi, Thai, Tamil and Burmese take 4 to 6 bytes
     * for a character. Of the longest emoji, at 35 bytes each, 29 fit.
     */
    private const int MOST_BYTES = 1024;

    /**
     * Splits the start of `$text` into at most `$most` graphemes
     * (user-perceived characters), so a letter with a combining accent counts
     * as one character just like a precomposed one. Invalid UTF-8 falls back
     * byte-by-byte, treating each byte as an unexplained character (the
     * conservative side) without guessing. The rest of a longer text is never
     * split.
     *
     * @return list<string>
     */
    public static function firstOf(
        #[SensitiveParameter] string $text,
        int $most,
    ): array {
        if ($text === '') {
            return [];
        }
        if (!mb_check_encoding(value: $text, encoding: 'UTF-8')) {
            return str_split(string: substr(string: $text, offset: 0, length: $most));
        }
        $start = mb_strcut(
            string: $text,
            start: 0,
            length: self::MOST_BYTES,
            encoding: 'UTF-8',
        );
        $graphemes = preg_split(
            pattern: '/(\X)/u',
            subject: $start,
            limit: -1,
            flags: PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY,
        );
        $characters = $graphemes === false ? str_split(string: $start) : $graphemes;
        // The cut can run through the last character, and what is left of it would count as a new one.
        if (strlen(string: $start) < strlen(string: $text) && count(value: $characters) > 1) {
            array_pop(array: $characters);
        }
        return array_slice(
            array: $characters,
            offset: 0,
            length: $most,
        );
    }
}
