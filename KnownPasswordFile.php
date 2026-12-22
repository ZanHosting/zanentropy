<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\KnownPasswordRank;
use ZanHosting\ZanEntropy\_dto\KnownPasswordSource;
use function array_key_exists;
use function hex2bin;
use function hexdec;
use function intdiv;
use function ord;
use function sha1;
use function strcmp;
use function substr;

/**
 * The passwords of the leaked lists, as a sorted file of short hashes read
 * in place. Have I Been Pwned's Pwned Passwords is the source: it
 * publishes each password as its SHA-1 with how often it was seen, so a
 * password is found by its SHA-1. The package ships the million most seen
 * (7 MB); the caller may name a larger file of the same format, such as
 * the hundred million most seen (701 MB).
 * The file, format "ZEKP" version 2, all integers big-endian:
 *     header, 64 bytes
 *          0  4  "ZEKP"
 *          4  2  version (2)
 *          6  1  d: how many hex digits of the SHA-1 name the bucket, 1 to 7
 *          7  1  s: how many bytes of the SHA-1 after them are stored
 *          8  1  r: bytes in a record, s + 1
 *          9  1  reserved
 *         10  2  C: rank classes, 1 to 256
 *         12  4  the fewest times an entry in the file was seen
 *         16  8  N: entries in the file
 *         24  8  entries in the whole list
 *         32  8  times seen, summed over the whole list
 *         40  4  the list's date, yyyymmdd
 *         44  4  where the class table starts (64)
 *         48  8  where the index starts (64 + 16 C)
 *         56  8  where the records start (the index + 4 (16^d + 1))
 *     the class table: C records of 16 bytes, the first rank, the last
 *     rank, the fewest and the most times seen, each u32; ranks count in
 *     the whole list, 1 the most seen
 *     the index: 16^d + 1 u32 record numbers; bucket b has the records
 *     from the b-th to the next
 *     the records, sorted by key within each bucket: the s bytes, then
 *     the rank class, u8
 *     the checksum, 16 bytes (DataFile)
 * Version 2 is version 1 with the checksum at the end; the builder turns
 * one into the other. Opening checks every field of the header against
 * the others and against the file's size, and a lookup checks each bound
 * it reads, so a damaged file raises a DataFileException instead of
 * answering. A lookup reads one index pair, one bucket and, when found,
 * one class record: under 3 KB however large the file.
 */
final class KnownPasswordFile
{
    public const string FILE = __DIR__ . '/data/known-passwords-top-million.bin';
    public const int VERSION = 2;
    private const int HEADER_BYTES = 64;
    private const int CLASS_BYTES = 16;

    private int $bucketDigits;
    private int $keyBytes;
    private int $recordBytes;
    private int $classes;
    private int $entries;
    private int $fewestTimesSeen;
    private int $classTable;
    private int $index;
    private int $records;

    /** @var array<string, ?int> The guesses of each string looked up in the measuring under way, or null. */
    private array $looked = [];

    private function __construct(private DataFile $file, string $header)
    {
        $this->bucketDigits = ord(character: $header[6]);
        $this->keyBytes = ord(character: $header[7]);
        $this->recordBytes = ord(character: $header[8]);
        $this->classes = DataFile::unsigned16(bytes: $header, at: 10);
        $this->fewestTimesSeen = DataFile::unsigned32(bytes: $header, at: 12);
        $this->entries = DataFile::unsigned64(bytes: $header, at: 16);
        $this->classTable = DataFile::unsigned32(bytes: $header, at: 44);
        $this->index = DataFile::unsigned64(bytes: $header, at: 48);
        $this->records = DataFile::unsigned64(bytes: $header, at: 56);
        $fits =
            $this->bucketDigits >= 1
            && $this->bucketDigits <= 7
            && $this->keyBytes >= 1
            && $this->bucketDigits + (2 * $this->keyBytes) <= 40
            && $this->recordBytes === $this->keyBytes + 1
            && $this->classes >= 1
            && $this->classes <= 256
            && $this->entries >= 0
            && $this->classTable === self::HEADER_BYTES
            && $this->index
                === $this->classTable
                    + (
                        self::CLASS_BYTES
                        * $this->classes
                    )
            && $this->records
                === $this->index
                    + (
                        4
                        * (
                            16
                            ** $this->bucketDigits
                            + 1
                        )
                    )
            && $this->records + ($this->entries * $this->recordBytes)
            === $file->bodyEnd();
        if (!$fits) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's known-password file {$file->path} has a header that does not fit it",
            );
        }
    }

    /** The file at `$path`, the package's own unless another is named, open for one measuring. */
    public static function open(string $path = self::FILE): self
    {
        [$file, $header] = DataFile::open(
            path: $path,
            name: 'ZEKP',
            version: self::VERSION,
            headerBytes: self::HEADER_BYTES,
        );
        return new self(file: $file, header: $header);
    }

    public function close(): void
    {
        $this->file->close();
        $this->looked = [];
    }

    /** Which list this is: how many passwords it holds and how often the least seen was seen. */
    public function source(bool $isLargerFile): KnownPasswordSource
    {
        return new KnownPasswordSource(
            isLargerFile: $isLargerFile,
            passwords: $this->entries,
            fewestTimesSeen: $this->fewestTimesSeen,
        );
    }

    /** Whether the file's checksum matches its bytes; reads the whole file once. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /** How many guesses an attacker who tries the list in order needs for `$password`, or null when it is not in the file. */
    public function guesses(#[SensitiveParameter] string $password): ?int
    {
        if (array_key_exists(key: $password, array: $this->looked)) {
            return $this->looked[$password];
        }
        return $this->looked[$password] =
            $this->find(
                password: $password,
            )?->guesses;
    }

    /** Where `$password` ranks among the leaked passwords, or null when it is not in the file. */
    public function find(#[SensitiveParameter] string $password): ?KnownPasswordRank
    {
        $class = $this->rankClassOf(password: $password);
        return $class === null ? null : $this->rankOf(class: $class);
    }

    /** The rank class of `$password` in this file, or null when it is not in it; for the builder of smaller files. */
    public function rankClassOf(#[SensitiveParameter] string $password): ?int
    {
        $sha1 = sha1(string: $password);
        $bucket = (int)hexdec(
            hex_string: substr(
                string: $sha1,
                offset: 0,
                length: $this->bucketDigits,
            ),
        );
        $key = (string)hex2bin(
            string: substr(
                string: $sha1,
                offset: $this->bucketDigits,
                length: 2 * $this->keyBytes,
            ),
        );
        $bounds = $this->file->read(
            offset: $this->index + (4 * $bucket),
            length: 8,
        );
        $first = DataFile::unsigned32(bytes: $bounds, at: 0);
        $after = DataFile::unsigned32(bytes: $bounds, at: 4);
        if ($after > $this->entries || $first > $after) {
            throw new DataFileException(
                message: "ZanEntropy's known-password file {$this->file->path} has a bucket outside its records",
            );
        }
        if ($after === $first) {
            return null;
        }
        $records = $this->file->read(
            offset: $this->records + ($first * $this->recordBytes),
            length: ($after - $first) * $this->recordBytes,
        );
        $low = 0;
        $high = $after - $first - 1;
        while ($low <= $high) {
            $middle = ($low + $high) >> 1;
            $order = strcmp(
                string1: substr(
                    string: $records,
                    offset: $middle * $this->recordBytes,
                    length: $this->keyBytes,
                ),
                string2: $key,
            );
            if ($order === 0) {
                return ord(
                    character: $records[($middle * $this->recordBytes)
                        + $this->keyBytes],
                );
            }
            if ($order < 0) {
                $low = $middle + 1;
            } else {
                $high = $middle - 1;
            }
        }
        return null;
    }

    /**
     * The file's header and class table as they are, so that a file made
     * from part of this one keeps its global ranks.
     *
     * @return array{string, string}
     */
    public function headerAndClasses(): array
    {
        return [
            $this->file->read(offset: 0, length: self::HEADER_BYTES),
            $this->file->read(
                offset: $this->classTable,
                length: self::CLASS_BYTES * $this->classes,
            ),
        ];
    }

    private function rankOf(int $class): KnownPasswordRank
    {
        if ($class >= $this->classes) {
            throw new DataFileException(
                message: "ZanEntropy's known-password file {$this->file->path} names a rank class it does not have",
            );
        }
        $ranks = $this->file->read(
            offset: $this->classTable + (self::CLASS_BYTES * $class),
            length: self::CLASS_BYTES,
        );
        $firstRank = DataFile::unsigned32(bytes: $ranks, at: 0);
        $lastRank = DataFile::unsigned32(bytes: $ranks, at: 4);
        if ($firstRank < 1 || $lastRank < $firstRank) {
            throw new DataFileException(
                message: "ZanEntropy's known-password file {$this->file->path} has a rank class out of order",
            );
        }
        return new KnownPasswordRank(
            firstRank: $firstRank,
            lastRank: $lastRank,
            guesses: intdiv(
                num1: $firstRank + $lastRank,
                num2: 2,
            ),
            fewestTimesSeen: DataFile::unsigned32(bytes: $ranks, at: 8),
            mostTimesSeen: DataFile::unsigned32(bytes: $ranks, at: 12),
        );
    }
}
