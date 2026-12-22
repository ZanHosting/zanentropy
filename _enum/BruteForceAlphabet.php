<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use function count;
use function str_contains;

/**
 * The alphabets an attacker tries every string of, in the order tried:
 * the smallest first, equal sizes in the order listed. A run of
 * characters is priced by the first alphabet that has all of them,
 * counting every string of every alphabet tried before it. The
 * generator's own character sets are here, so what it makes is priced as
 * an attacker who knows the generator would price it. The value is the
 * alphabet's name.
 */
enum BruteForceAlphabet: string
{
    case DIGITS = 'digits';
    case HEX_LOWER_CASE = 'hex';
    case HEX_CAPITALS = 'HEX';
    case LOWER_CASE = 'lower';
    case CAPITALS = 'upper';
    /** The generator's set of 32: lower case without l and o, and the digits 2 to 9. */
    case GENERATOR_LOWER_CASE_AND_DIGITS_32 = 'zan-phone32';
    case BASE32 = 'base32';
    /** The 32 ASCII symbols and the space. */
    case SYMBOLS = 'symbols';
    case LOWER_CASE_AND_DIGITS = 'lower+digits';
    case CAPITALS_AND_DIGITS = 'upper+digits';
    case DIGITS_AND_SYMBOLS = 'digits+symbols';
    case LETTERS = 'letters';
    /** Letters and digits without 0 O o 1 l I. */
    case GENERATOR_LETTERS_AND_DIGITS_56 = 'zan-alnum56';
    /** The generator's set of 59: the 56, and - . _ */
    case GENERATOR_LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59 = 'zan-safe59';
    case LOWER_CASE_AND_SYMBOLS = 'lower+symbols';
    case CAPITALS_AND_SYMBOLS = 'upper+symbols';
    case LETTERS_AND_DIGITS = 'alnum62';
    /** The generator's set of 64: the 56, and - . _ ! @ # + = */
    case GENERATOR_LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64 = 'zan-extended64';
    case BASE64 = 'base64';
    case BASE64_URL = 'base64url';
    case LOWER_CASE_DIGITS_AND_SYMBOLS = 'lower+digits+symbols';
    case CAPITALS_DIGITS_AND_SYMBOLS = 'upper+digits+symbols';
    case LETTERS_AND_SYMBOLS = 'letters+symbols';
    /** Every printable ASCII character but the space. */
    case PRINTABLE_ASCII_94 = 'printable94';
    case PRINTABLE_ASCII_AND_SPACE_95 = 'printable95';
    /** Anything: the 95, and 64 more for characters outside ASCII. */
    case ANY = 'any';

    private const string LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const string UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const string DIGIT = '0123456789';
    private const string SYMBOL = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    private const string PRINTABLE =
        self::LOWER
            . self::UPPER
            . self::DIGIT
            . "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    /** The characters outside ASCII that ANY counts. */
    public const int OTHER_CHARACTERS = 64;

    /** The alphabet's characters; empty for ANY, which has every character. */
    public function characters(): string
    {
        return match ($this) {
            self::DIGITS => self::DIGIT,
            self::HEX_LOWER_CASE => '0123456789abcdef',
            self::HEX_CAPITALS => '0123456789ABCDEF',
            self::LOWER_CASE => self::LOWER,
            self::CAPITALS => self::UPPER,
            self::GENERATOR_LOWER_CASE_AND_DIGITS_32 => 'abcdefghijkmnpqrstuvwxyz23456789',
            self::BASE32 => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
            self::SYMBOLS => self::SYMBOL,
            self::LOWER_CASE_AND_DIGITS => self::LOWER . self::DIGIT,
            self::CAPITALS_AND_DIGITS => self::UPPER . self::DIGIT,
            self::DIGITS_AND_SYMBOLS => self::DIGIT . self::SYMBOL,
            self::LETTERS => self::LOWER . self::UPPER,
            self::GENERATOR_LETTERS_AND_DIGITS_56 => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789',
            self::GENERATOR_LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59
                => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-._',
            self::LOWER_CASE_AND_SYMBOLS => self::LOWER . self::SYMBOL,
            self::CAPITALS_AND_SYMBOLS => self::UPPER . self::SYMBOL,
            self::LETTERS_AND_DIGITS => self::LOWER . self::UPPER . self::DIGIT,
            self::GENERATOR_LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64
                => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-._!@#+=',
            self::BASE64 => self::LOWER . self::UPPER . self::DIGIT . '+/',
            self::BASE64_URL => self::LOWER . self::UPPER . self::DIGIT . '-_',
            self::LOWER_CASE_DIGITS_AND_SYMBOLS => self::LOWER
                . self::DIGIT
                . self::SYMBOL,
            self::CAPITALS_DIGITS_AND_SYMBOLS => self::UPPER
                . self::DIGIT
                . self::SYMBOL,
            self::LETTERS_AND_SYMBOLS => self::LOWER
                . self::UPPER
                . self::SYMBOL,
            self::PRINTABLE_ASCII_94 => self::PRINTABLE,
            self::PRINTABLE_ASCII_AND_SPACE_95 => self::PRINTABLE . ' ',
            self::ANY => '',
        };
    }

    /** How many characters the alphabet has. */
    public function size(): int
    {
        return match ($this) {
            self::DIGITS => 10,
            self::HEX_LOWER_CASE, self::HEX_CAPITALS => 16,
            self::LOWER_CASE, self::CAPITALS => 26,
            self::GENERATOR_LOWER_CASE_AND_DIGITS_32, self::BASE32 => 32,
            self::SYMBOLS => 33,
            self::LOWER_CASE_AND_DIGITS, self::CAPITALS_AND_DIGITS => 36,
            self::DIGITS_AND_SYMBOLS => 43,
            self::LETTERS => 52,
            self::GENERATOR_LETTERS_AND_DIGITS_56 => 56,
            self::GENERATOR_LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
            self::LOWER_CASE_AND_SYMBOLS,
            self::CAPITALS_AND_SYMBOLS,
                => 59,
            self::LETTERS_AND_DIGITS => 62,
            self::GENERATOR_LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64, self::BASE64, self::BASE64_URL => 64,
            self::LOWER_CASE_DIGITS_AND_SYMBOLS, self::CAPITALS_DIGITS_AND_SYMBOLS => 69,
            self::LETTERS_AND_SYMBOLS => 85,
            self::PRINTABLE_ASCII_94 => 94,
            self::PRINTABLE_ASCII_AND_SPACE_95 => 95,
            self::ANY => 95 + self::OTHER_CHARACTERS,
        };
    }

    /** Whether a run priced by this alphabet reads as letters, so that a word after it pays the junction of two words. */
    public function isLettersOnly(): bool
    {
        return (
            $this === self::LOWER_CASE
                || $this === self::CAPITALS
                || $this
                === self::LETTERS
        );
    }

    /**
     * The first alphabet, from the one at `$from` in the order tried, that
     * has every one of `$characters` (the keys).
     *
     * @param array<int|string, true> $characters
     */
    public static function firstHolding(array $characters, int $from = 0): int
    {
        $alphabets = self::cases();
        $last = count(value: $alphabets) - 1;
        for ($index = $from; $index < $last; $index++) {
            $set = $alphabets[$index]->characters();
            foreach ($characters as $character => $_) {
                if (!str_contains(haystack: $set, needle: (string)$character)) {
                    continue 2;
                }
            }
            return $index;
        }
        return $last;
    }
}
