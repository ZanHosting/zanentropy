<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use function log;
use function strlen;

/**
 * The characters a random password is drawn from. Each leaves out the
 * characters that are hard to tell apart (0 O o 1 l I) and those that
 * break when pasted, and each is among the alphabets the measure tries,
 * so a password made from it is priced exactly.
 */
enum CharacterSet
{
    /** 64: letters and digits without 0 O o 1 l I, and - . _ ! @ # + = */
    case LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64;
    /** 59: the same letters and digits, and - . _, safe in file names, addresses and shells. */
    case LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59;
    /** 32: lower case without l and o, and the digits 2 to 9, typed on a phone without Shift. */
    case LOWER_CASE_AND_DIGITS_32;

    /** The set's characters. */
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

    /** The exact bits of one character drawn from the set. */
    public function bitsPerCharacter(): float
    {
        return log(num: strlen(string: $this->characters()), base: 2);
    }

    /** The alphabet the measure prices the set's passwords by. */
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
