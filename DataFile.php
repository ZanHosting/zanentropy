<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function bin2hex;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function fopen;
use function fread;
use function fseek;
use function fstat;
use function getmypid;
use function hash;
use function hash_equals;
use function hash_final;
use function hash_init;
use function hash_update;
use function min;
use function ord;
use function rename;
use function stream_set_read_buffer;
use function strlen;
use function substr;

/**
 * Binary data file opened for random-access reads. Every file begins with a
 * header (four-byte magic name and two-byte version) and ends with a 16-byte
 * xxh128 checksum covering all preceding bytes. Every read is bounds-checked
 * against the file size first, so a corrupt offset or length throws
 * DataFileException instead of reading out of range or allocating huge buffers.
 *
 * No file is used before its integrity is verified. On first open in a process,
 * files up to LARGEST_READ_WHOLE are checksummed in full (~40 MB total for the
 * bundled files, once per worker), and the process caches the file's device,
 * inode, size, and mtime so subsequent opens cost a single fstat. Larger files
 * (such as a 701 MB leaked-password file) are verified once at install time by
 * `scripts/zanentropy-data.php verify`, which writes a sidecar stamp
 * (STAMP_SUFFIX); workers validate that stamp against the file's size, mtime,
 * first-megabyte digest, and stored checksum. Any failure throws
 * DataFileException and refuses to read the file. Small files loaded whole for
 * each measurement are checksummed on every read.
 *
 * @internal
 */
final class DataFile
{
    public const int CHECKSUM_BYTES = 16;
    /** Maximum file size checksummed in full on first open; larger files require a verification stamp. */
    public const int LARGEST_READ_WHOLE = 64 << 20;
    /** Filename suffix appended for a large file's verification stamp. */
    public const string STAMP_SUFFIX = '.verified';
    /** Number of leading bytes hashed in a large file's verification stamp. */
    private const int STAMPED_START = 1 << 20;

    /** @var array<string, string> Verified files in this process, keyed by path, storing device, inode, size, and mtime. */
    private static array $verified = [];

    /**
     * @param resource $handle
     * @param int $size Total file size in bytes, including the trailing checksum.
     */
    private function __construct(
        private $handle,
        public readonly string $path,
        public readonly int $size,
    ) {}

    /**
     * Opens `$path` and verifies that its `$headerBytes`-byte header begins with
     * `$name` and `$version`.
     *
     * @return array{self, string} The opened file and its raw header bytes.
     */
    public static function open(
        string $path,
        string $name,
        int $version,
        int $headerBytes,
    ): array {
        $handle = @fopen(filename: $path, mode: 'rb');
        if ($handle === false) {
            throw new DataFileException(
                message: "ZanEntropy cannot open its data file {$path}",
            );
        }
        stream_set_read_buffer(stream: $handle, size: 0);
        $status = fstat(stream: $handle);
        $file = new self(
            handle: $handle,
            path: $path,
            size: $status === false
                ? 0
                : $status['size'],
        );
        if ($file->size < $headerBytes + self::CHECKSUM_BYTES) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's data file {$path} is too short to hold its header",
            );
        }
        $header = $file->read(offset: 0, length: $headerBytes);
        if (
            substr(string: $header, offset: 0, length: 4) !== $name
            || self::unsigned16(bytes: $header, at: 4) !== $version
        ) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's data file {$path} is not {$name} version {$version}",
            );
        }
        $signature = $status === false
            ? ''
            : "{$status['dev']}:{$status['ino']}:{$status['size']}:{$status['mtime']}";
        if ((self::$verified[$path] ?? null) !== $signature) {
            $isWhole = $file->size <= self::LARGEST_READ_WHOLE
                ? $file->checksumMatches()
                : $file->stampMatches(
                    modified: $status === false ? 0 : $status['mtime'],
                );
            if (!$isWhole) {
                $file->close();
                throw new DataFileException(
                    message: $file->size <= self::LARGEST_READ_WHOLE
                        ? "ZanEntropy's data file {$path} does not match its checksum"
                        : "ZanEntropy's data file {$path} has no stamp that matches it; it must be checked with `php scripts/zanentropy-data.php verify {$path}` after it is installed",
                );
            }
            self::$verified[$path] = $signature;
        }
        return [$file, $header];
    }

    /**
     * Reads the large file at `$path` in full and, if its checksum matches,
     * writes the verification stamp workers check. Returns false without
     * writing a stamp on mismatch. The stamp is written atomically via a
     * temporary file so workers never observe a partial stamp.
     */
    public static function stamp(string $path): bool
    {
        $handle = @fopen(filename: $path, mode: 'rb');
        if ($handle === false) {
            throw new DataFileException(
                message: "ZanEntropy cannot open the data file {$path}",
            );
        }
        $status = fstat(stream: $handle);
        $file = new self(
            handle: $handle,
            path: $path,
            size: $status === false
                ? 0
                : $status['size'],
        );
        try {
            if (
                $file->size < self::CHECKSUM_BYTES
                || !$file->checksumMatches()
            ) {
                return false;
            }
            $temporary = $path . self::STAMP_SUFFIX . '.' . getmypid();
            file_put_contents(
                filename: $temporary,
                data: $file->stampLine(
                    modified: $status === false ? 0 : $status['mtime'],
                ),
            );
            rename(from: $temporary, to: $path . self::STAMP_SUFFIX);
            return true;
        } finally {
            $file->close();
        }
    }

    /** Returns true if the sidecar verification stamp matches this file. */
    private function stampMatches(int $modified): bool
    {
        $stamp = @file_get_contents(filename: $this->path . self::STAMP_SUFFIX);
        return $stamp !== false
            && hash_equals(
                known_string: $stamp,
                user_string: $this->stampLine(modified: $modified),
            );
    }

    /** Builds the stamp string from this file's size, mtime, first-megabyte digest, and stored checksum. */
    private function stampLine(int $modified): string
    {
        fseek(stream: $this->handle, offset: $this->bodyEnd());
        $stored = fread(stream: $this->handle, length: self::CHECKSUM_BYTES);
        if ($stored === false) {
            $stored = '';
        }
        return (
            'ZanEntropy data file verified: '
                . $this->size
                . ' bytes, modified '
                . $modified
                . ', start '
                . hash(
                    algo: 'xxh128',
                    data: $this->read(
                        offset: 0,
                        length: min(self::STAMPED_START, $this->bodyEnd()),
                    ),
                )
                . ', checksum '
                . bin2hex(string: $stored)
                . "\n"
        );
    }

    /** Byte offset where the payload ends (just before the trailing checksum). */
    public function bodyEnd(): int
    {
        return $this->size - self::CHECKSUM_BYTES;
    }

    /** Reads `$length` bytes starting at `$offset`, which must lie before the trailing checksum. */
    public function read(int $offset, int $length): string
    {
        if (
            $offset < 0
            || $length < 0
            || $offset > $this->bodyEnd() - $length
        ) {
            throw new DataFileException(
                message: "ZanEntropy's data file {$this->path} points outside itself",
            );
        }
        if ($length === 0) {
            return '';
        }
        if (fseek(stream: $this->handle, offset: $offset) !== 0) {
            throw new DataFileException(
                message: "ZanEntropy cannot seek in its data file {$this->path}",
            );
        }
        $bytes = fread(stream: $this->handle, length: $length);
        if ($bytes === false || strlen(string: $bytes) !== $length) {
            throw new DataFileException(
                message: "ZanEntropy read short from its data file {$this->path}",
            );
        }
        return $bytes;
    }

    /** Verifies the file's checksum by reading the entire file once. */
    public function checksumMatches(): bool
    {
        $context = hash_init(algo: 'xxh128');
        $chunk = 1 << 20;
        for ($at = 0; $at < $this->bodyEnd(); $at += $chunk) {
            hash_update(
                context: $context,
                data: $this->read(
                    offset: $at,
                    length: min($chunk, $this->bodyEnd() - $at),
                ),
            );
        }
        fseek(stream: $this->handle, offset: $this->bodyEnd());
        $stored = fread(stream: $this->handle, length: self::CHECKSUM_BYTES);
        return $stored !== false
            && hash_equals(
                known_string: $stored,
                user_string: hash_final(context: $context, binary: true),
            );
    }

    public function close(): void
    {
        fclose(stream: $this->handle);
    }

    /**
     * Reads a small file in full and verifies its checksum, returning all
     * payload bytes before the checksum.
     */
    public static function readWhole(
        string $path,
        string $name,
        int $version,
    ): string {
        $bytes = @file_get_contents(filename: $path);
        if ($bytes === false) {
            throw new DataFileException(
                message: "ZanEntropy cannot read its data file {$path}",
            );
        }
        $body = substr(
            string: $bytes,
            offset: 0,
            length: -self::CHECKSUM_BYTES,
        );
        $isWhole =
            strlen(string: $bytes) >= 6 + self::CHECKSUM_BYTES
            && substr(string: $bytes, offset: 0, length: 4) === $name
            && self::unsigned16(bytes: $bytes, at: 4) === $version
            && hash_equals(
                known_string: substr(
                    string: $bytes,
                    offset: -self::CHECKSUM_BYTES,
                ),
                user_string: self::checksumOf(bytes: $body),
            );
        if (!$isWhole) {
            throw new DataFileException(
                message: "ZanEntropy's data file {$path} is damaged or not {$name} version {$version}",
            );
        }
        return $body;
    }

    /** Returns the trailing checksum stored at the end of `$bytes`. */
    public static function checksumOf(string $bytes): string
    {
        return hash(algo: 'xxh128', data: $bytes, binary: true);
    }

    /** Reads a big-endian uint32 at byte offset `$at` in `$bytes`. */
    public static function unsigned32(string $bytes, int $at): int
    {
        return (
            (ord(character: $bytes[$at]) << 24)
                | (
                    ord(
                        character: $bytes[$at + 1],
                    ) << 16
                )
                | (ord(character: $bytes[$at + 2]) << 8)
                | ord(
                    character: $bytes[$at + 3],
                )
        );
    }

    /** Reads a big-endian uint16 at byte offset `$at` in `$bytes`. */
    public static function unsigned16(string $bytes, int $at): int
    {
        return (
            (ord(character: $bytes[$at]) << 8)
                | ord(
                    character: $bytes[$at + 1],
                )
        );
    }

    /** Reads a big-endian uint64 at byte offset `$at` in `$bytes` (must be below 2^63). */
    public static function unsigned64(string $bytes, int $at): int
    {
        return (
            (self::unsigned32(bytes: $bytes, at: $at) << 32)
                | self::unsigned32(bytes: $bytes, at: $at + 4)
        );
    }
}
