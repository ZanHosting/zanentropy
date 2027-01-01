<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function ord;
use function strlen;
use function strpos;

/**
 * Measured bit penalties for common symbol and digit habits on the leaked
 * password list: how many bits further down the list adding a symbol or a
 * 1-to-4-digit number at the start or end moves 3,000 common words, plus the
 * cost of placing a separator between two words. Loaded whole per measurement
 * (11 KB) with checksum verification.
 *
 * File format ("ZEKH" version 2): "ZEKH", version u16, reserved u16, then each
 * price as one byte in eighths of a bit: 33 bytes for trailing symbols (ordered
 * by SYMBOLS), 33 for leading symbols, 33 for separators between words (255 if
 * unmeasured), then 1-, 2-, 3-, and 4-digit trailing numbers (10, 100, 1,000,
 * and 10,000 bytes indexed by value), 1- and 2-digit leading numbers (10 and
 * 100 bytes), and the 16-byte checksum (DataFile). Version 2 adds the checksum
 * to the prototype's version 1 (build_habits.php).
 *
 * @internal
 */
final readonly class HabitPrices
{
    public const string FILE = __DIR__ . '/data/en-habit-prices.bin';
    public const int VERSION = 2;
    /** Payload length in bytes before the trailing checksum. */
    public const int BYTES = 11327;
    /** The 33 symbols in the order stored in the file. */
    public const string SYMBOLS = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    /** Fallback cost for unmeasured separators: matches the costliest measured one ("=", 18.2). */
    private const float UNMEASURED_SEPARATOR = 18.2;
    private const int SYMBOL_AT_END = 8;
    private const int SYMBOL_AT_START = 41;
    private const int SEPARATOR = 74;
    /** Byte offsets for 1-to-4-digit trailing numbers. */
    private const array DIGITS_AT_END = [
        1 => 107,
        2 => 117,
        3 => 217,
        4 => 1217,
    ];
    /** Byte offsets for 1- and 2-digit leading numbers. */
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

    /** Returns the index of `$symbol` in SYMBOLS, or null if not listed. */
    public static function symbolIndex(#[SensitiveParameter] string $symbol): ?int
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

    /** Extra cost of a separator symbol between two words compared with concatenating them. */
    public function separator(int $symbolIndex): float
    {
        $byte = ord(character: $this->prices[self::SEPARATOR + $symbolIndex]);
        return $byte === 255 ? self::UNMEASURED_SEPARATOR : $byte / 8;
    }

    /** Cost of appending `$value` formatted with `$digits` digits (1 to 4). */
    public function digitsAtEnd(int $digits, int $value): float
    {
        return $this->eighths(at: self::DIGITS_AT_END[$digits] + $value);
    }

    /** Cost of prepending `$value` formatted with `$digits` digits (1 or 2). */
    public function digitsAtStart(int $digits, int $value): float
    {
        return $this->eighths(at: self::DIGITS_AT_START[$digits] + $value);
    }

    private function eighths(int $at): float
    {
        return ord(character: $this->prices[$at]) / 8;
    }
}
