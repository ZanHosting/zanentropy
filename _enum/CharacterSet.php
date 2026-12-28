<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use function log;
use function strlen;

/**
 * Character sets available for random password generation. Each omits
 * visually ambiguous characters (`0 O o 1 l I`) and paste-unsafe characters,
 * and matches a corresponding BruteForceAlphabet for exact pricing.
 */
enum CharacterSet
{
    /** 64 characters: unambiguous alphanumerics plus `- . _ ! @ # + =`. */
    case LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64;
    /** 59 characters: unambiguous alphanumerics plus `- . _`, safe in filenames, URLs, and shells. */
    case LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59;
    /** 32 characters: lowercase without `l`/`o` plus digits `2`–`9`, easy to type on a phone without Shift. */
    case LOWER_CASE_AND_DIGITS_32;

    /** Characters in this set. */
    public function characters(): string
    {
        return match ($this) {
            self::LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64
                => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-._!@#+=',
            self::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59
                => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-._',
            self::LOWER_CASE_AND_DIGITS_32 => 'abcdefghijkmnpqrstuvwxyz23456789',
        };
    }

    /** Exact entropy in bits per character drawn uniformly from this set. */
    public function bitsPerCharacter(): float
    {
        return log(num: strlen(string: $this->characters()), base: 2);
    }

    /**
     * Corresponding BruteForceAlphabet used when pricing passwords generated from this set.
     *
     * @internal
     */
    public function alphabet(): BruteForceAlphabet
    {
        return match ($this) {
            self::LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64
                => BruteForceAlphabet::GENERATOR_LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64,
            self::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59
                => BruteForceAlphabet::GENERATOR_LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
            self::LOWER_CASE_AND_DIGITS_32 => BruteForceAlphabet::GENERATOR_LOWER_CASE_AND_DIGITS_32,
        };
    }
}
