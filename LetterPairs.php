<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function strlen;
use function substr;

/**
 * What each letter costs after the one before it, learned from how the
 * first 100,000 words of the measuring list are spelled (each word once,
 * so it says how words are spelled, not which are popular). It prices
 * runs of letters no word explains, such as a made-up but pronounceable
 * name: inside words a letter costs 3.63 bits on average, against 4.70
 * for any of 26. Read whole for one measuring (726 bytes), its checksum
 * checked.
 * The file, "ZEKL" version 2: "ZEKL", version u16, alphabet size u8 (26),
 * reserved u8, then 27 rows of 26 bytes, each sixteenths of a bit: row 0
 * for the first letter of a run, row i for a letter after the i-th
 * letter; then the checksum (DataFile). Version 2 is the prototype's
 * version 1 (build_letters.php) with the checksum.
 */
final readonly class LetterPairs
{
    public const string FILE = __DIR__ . '/data/en-letter-pairs.bin';
    public const int VERSION = 2;
    /** The bytes before the checksum. */
    public const int BYTES = 710;

    private function __construct(private string $costs) {}

    public static function read(): self
    {
        $file = DataFile::readWhole(
            path: self::FILE,
            name: 'ZEKL',
            version: self::VERSION,
        );
        if (
            strlen(string: $file) !== self::BYTES
            || ord(character: $file[6])
                !== 26
        ) {
            throw new DataFileException(
                message: 'ZanEntropy\'s letter pairs '
                    . self::FILE
                    . ' are not 26 letters of '
                    . self::BYTES
                    . ' bytes',
            );
        }
        return new self(costs: substr(string: $file, offset: 8));
    }

    /**
     * The bits of the letter numbered `$letter` (0 for a) after the
     * letter numbered `$previous` minus one (0 at the start of a run).
     */
    public function bits(int $previous, int $letter): float
    {
        return ord(character: $this->costs[($previous * 26) + $letter]) / 16;
    }
}
