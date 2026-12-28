<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function strlen;
use function substr;

/**
 * Letter-bigram cost table learned from unique spellings of the first 100,000
 * words in the measuring list (measuring spelling patterns rather than word
 * frequency). Prices unexplained letter runs such as pronounceable invented
 * names: inside words a letter averages 3.63 bits, compared with 4.70 for a
 * uniform letter out of 26. Loaded whole per measurement (726 bytes) with
 * checksum verification.
 *
 * File format ("ZEKL" version 2): "ZEKL", version u16, alphabet size u8 (26),
 * reserved u8, then 27 rows of 26 bytes in sixteenths of a bit (row 0 for the
 * first letter of a run; row i for a letter following the i-th letter), and
 * the 16-byte checksum (DataFile). Version 2 adds the checksum to the
 * prototype's version 1 (build_letters.php).
 *
 * @internal
 */
final readonly class LetterPairs
{
    public const string FILE = __DIR__ . '/data/en-letter-pairs.bin';
    public const int VERSION = 2;
    /** Payload length in bytes before the trailing checksum. */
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
     * Returns the cost in bits of letter `$letter` (0 for `a`) following
     * `$previous` (0 at the start of a run; otherwise letter index + 1).
     */
    public function bits(int $previous, int $letter): float
    {
        return ord(character: $this->costs[($previous * 26) + $letter]) / 16;
    }
}
