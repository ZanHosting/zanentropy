<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function mb_check_encoding;
use function preg_split;
use function str_split;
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
     * Splits `$text` into graphemes (user-perceived characters), so a letter
     * with a combining accent counts as one character just like a precomposed
     * one. Invalid UTF-8 falls back byte-by-byte, treating each byte as an
     * unexplained character (the conservative side) without guessing.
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
