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
 * Sorted binary index of leaked-password SHA-1 prefixes for random-access
 * lookups. Built from Have I Been Pwned's Pwned Passwords (SHA-1 hashes with
 * prevalence counts). The package bundles the top 1 million (7 MB); callers may
 * supply a larger file in the same format, such as the top 100 million (701 MB).
 *
 * File format ("ZEKP" version 2, all integers big-endian):
 *     header, 64 bytes
 *          0  4  "ZEKP"
 *          4  2  version (2)
 *          6  1  d: hex digits of the SHA-1 used as the bucket index, 1 to 7
 *          7  1  s: remaining SHA-1 bytes stored per record
 *          8  1  r: bytes per record, s + 1
 *          9  1  reserved
 *         10  2  C: rank classes, 1 to 256
 *         12  4  minimum occurrence count in the file
 *         16  8  N: entries in the file
 *         24  8  entries in the full list
 *         32  8  total occurrence count summed over the full list
 *         40  4  list date, yyyymmdd
 *         44  4  class table offset (64)
 *         48  8  bucket index offset (64 + 16 * C)
 *         56  8  records offset (index offset + 4 * (16^d + 1))
 *     class table: C records of 16 bytes (first rank, last rank, minimum count,
 *     maximum count, each u32); ranks are 1-based across the full list
 *     index: 16^d + 1 u32 record indices; bucket b holds [index[b], index[b+1])
 *     records, sorted by key within each bucket: s key bytes, then u8 rank class
 *     checksum: 16 bytes (DataFile)
 *
 * Version 2 appends the checksum to version 1. Opening validates every header
 * field against the others and against the file size, and lookups bounds-check
 * every read so corruption throws DataFileException. Each lookup reads one
 * index pair, one bucket, and (on a hit) one class record—under 3 KB
 * regardless of file size.
 *
 * @internal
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

    /** @var array<string, ?int> Cached guess counts for strings checked during the current measurement (or null if absent). */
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

    /** Opens the file at `$path` (defaulting to the bundled top million) for a single measurement. */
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

    /** Returns metadata describing this list: entry count and minimum prevalence count. */
    public function source(bool $isLargerFile): KnownPasswordSource
    {
        return new KnownPasswordSource(
            isLargerFile: $isLargerFile,
            passwords: $this->entries,
            fewestTimesSeen: $this->fewestTimesSeen,
        );
    }

    /** Verifies the file's checksum by reading the entire file once. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /** Returns estimated guesses needed for an attacker scanning the list in order to hit `$password`, or null if absent. */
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

    /** Returns the rank range of `$password` in the leaked-password list, or null if absent. */
    public function find(#[SensitiveParameter] string $password): ?KnownPasswordRank
    {
        $class = $this->rankClassOf(password: $password);
        return $class === null ? null : $this->rankOf(class: $class);
    }

    /** Returns the rank class byte for `$password`, or null if absent (used when building smaller subset files). */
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
     * Returns the raw header and class table bytes so subset files built from
     * this one preserve global rank numbering.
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
