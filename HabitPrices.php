<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function strlen;
use function strpos;

/**
 * What people's habits with symbols and digits cost, measured on the
 * list of leaked passwords: how many bits further down it a symbol or a
 * value of one to four digits added at the end or the start of 3,000
 * common words moves them, and what a separator between two words costs
 * over none. Read whole for one measuring (11 KB), its checksum checked.
 * The file, "ZEKH" version 2: "ZEKH", version u16, reserved u16, then each
 * price as one byte of eighths of a bit: 33 bytes for a symbol at the
 * end, in the order of SYMBOLS; 33 for one at the start; 33 for one
 * between two words (255 where it was not measured); then a value of 1,
 * 2, 3 and 4 digits at the end (10, 100, 1,000 and 10,000 bytes, by value)
 * and of 1 and 2 digits at the start (10 and 100); then the checksum
 * (DataFile). Version 2 is the prototype's version 1 (build_habits.php)
 * with the checksum; the builder turns one into the other.
 */
final readonly class HabitPrices
{
    public const string FILE = __DIR__ . '/data/en-habit-prices.bin';
    public const int VERSION = 2;
    /** The bytes before the checksum. */
    public const int BYTES = 11327;
    /** The 33 symbols, in the order the file prices them. */
    public const string SYMBOLS = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    /** A separator nobody measured: the dearest measured one ("=", 18.2). */
    private const float UNMEASURED_SEPARATOR = 18.2;
    private const int SYMBOL_AT_END = 8;
    private const int SYMBOL_AT_START = 41;
    private const int SEPARATOR = 74;
    /** Where the values of 1 to 4 digits at the end start. */
    private const array DIGITS_AT_END = [
        1 => 107,
        2 => 117,
        3 => 217,
        4 => 1217,
    ];
    /** Where the values of 1 or 2 digits at the start start. */
    private const array DIGITS_AT_START = [1 => 11217, 2 => 11227];

    private function __construct(private string $prices) {}

    public static function read(): self
    {
        $prices = DataFile::readWhole(
            path: self::FILE,
            name: 'ZEKH',
            version: self::VERSION,
        );
        if (strlen(string: $prices) !== self::BYTES) {
            throw new DataFileException(
                message: 'ZanEntropy\'s habit prices '
                    . self::FILE
                    . ' are not '
                    . self::BYTES
                    . ' bytes long',
            );
        }
        return new self(prices: $prices);
    }

    /** Where `$symbol` is in SYMBOLS, or null for a character that is not one. */
    public static function symbolIndex(string $symbol): ?int
    {
        $index = strpos(haystack: self::SYMBOLS, needle: $symbol);
        return $index === false ? null : $index;
    }

    public function symbolAtEnd(int $symbolIndex): float
    {
        return $this->eighths(at: self::SYMBOL_AT_END + $symbolIndex);
    }

    public function symbolAtStart(int $symbolIndex): float
    {
        return $this->eighths(at: self::SYMBOL_AT_START + $symbolIndex);
    }

    /** A symbol between two words, over joining them with nothing. */
    public function separator(int $symbolIndex): float
    {
        $byte = ord(character: $this->prices[self::SEPARATOR + $symbolIndex]);
        return $byte === 255 ? self::UNMEASURED_SEPARATOR : $byte / 8;
    }

    /** `$value`, written in `$digits` digits (1 to 4), added at the end. */
    public function digitsAtEnd(int $digits, int $value): float
    {
        return $this->eighths(at: self::DIGITS_AT_END[$digits] + $value);
    }

    /** `$value`, written in `$digits` digits (1 or 2), added at the start. */
    public function digitsAtStart(int $digits, int $value): float
    {
        return $this->eighths(at: self::DIGITS_AT_START[$digits] + $value);
    }

    private function eighths(int $at): float
    {
        return ord(character: $this->prices[$at]) / 8;
    }
}
