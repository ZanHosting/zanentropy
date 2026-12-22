<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function mb_check_encoding;
use function preg_split;
use function str_split;
use const PREG_SPLIT_DELIM_CAPTURE;
use const PREG_SPLIT_NO_EMPTY;

/** The characters of a string as the measure counts them. */
final class Characters
{
    /**
     * The characters of `$text`: each a grapheme, what a person sees as one
     * character, so that a letter with a combining accent is one character
     * as a precomposed one is. A string that is not valid UTF-8 is taken
     * byte by byte, each byte one character that no word, name or pattern
     * explains: that rates it low, the safe side, and nothing in it is
     * guessed at.
     *
     * @return list<string>
     */
    public static function of(string $text): array
    {
        if ($text === '') {
            return [];
        }
        if (!mb_check_encoding(value: $text, encoding: 'UTF-8')) {
            return str_split(string: $text);
        }
        $graphemes = preg_split(
            pattern: '/(\X)/u',
            subject: $text,
            limit: -1,
            flags: PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY,
        );
        return $graphemes === false ? str_split(string: $text) : $graphemes;
    }
}
