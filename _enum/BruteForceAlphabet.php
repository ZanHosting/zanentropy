<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use SensitiveParameter;
use function count;
use function str_contains;

/**
 * Character alphabets tried in brute-force order (smallest first, then enum
 * order for ties). Each run is priced using the first alphabet covering all
 * its characters, counting all strings in earlier alphabets. Includes the
 * generator's own character sets so generated passwords are priced as an
 * informed attacker would.
 *
 * @internal
 */
enum BruteForceAlphabet: string
{
    case DIGITS = 'digits';
    case HEX_LOWER_CASE = 'hex';
    case HEX_CAPITALS = 'HEX';
    case LOWER_CASE = 'lower';
    case CAPITALS = 'upper';
    /** Generator's 32-character set: lowercase without `l`/`o`, plus digits `2`–`9`. */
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
    /** Generator's 59-character set: the 56 unambiguous alphanumerics plus `- . _`. */
    case GENERATOR_LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59 = 'zan-safe59';
    case LOWER_CASE_AND_SYMBOLS = 'lower+symbols';
    case CAPITALS_AND_SYMBOLS = 'upper+symbols';
    case LETTERS_AND_DIGITS = 'alnum62';
    /** Generator's 64-character set: the 56 unambiguous alphanumerics plus `- . _ ! @ # + =`. */
    case GENERATOR_LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64 = 'zan-extended64';
    case BASE64 = 'base64';
    case BASE64_URL = 'base64url';
    case LOWER_CASE_DIGITS_AND_SYMBOLS = 'lower+digits+symbols';
    case CAPITALS_DIGITS_AND_SYMBOLS = 'upper+digits+symbols';
    case LETTERS_AND_SYMBOLS = 'letters+symbols';
    /** All printable ASCII characters excluding space. */
    case PRINTABLE_ASCII_94 = 'printable94';
    case PRINTABLE_ASCII_AND_SPACE_95 = 'printable95';
    /** Catch-all alphabet: the 95 printable ASCII characters plus 64 slots for non-ASCII characters. */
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
    /** Number of non-ASCII slots counted by ANY. */
    public const int OTHER_CHARACTERS = 64;

    /** Characters belonging to this alphabet (empty for ANY, which matches everything). */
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

    /** Number of characters in this alphabet. */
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

    /** Returns true if runs in this alphabet count as letters (so a following word pays the word-junction cost). */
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
     * Returns the first alphabet (starting at `$from` in trial order) that
     * contains every character key in `$characters`.
     *
     * @param array<int|string, true> $characters
     */
    public static function firstHolding(#[SensitiveParameter] array $characters, int $from = 0): int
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
