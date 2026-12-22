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
 * One of the package's data files, open to be read in place. Every file
 * has its own header, starting with a four-byte name and a two-byte
 * version, and ends with a 16-byte checksum, the xxh128 of every byte
 * before it. Every read is checked against the file's size before it is
 * made, so a damaged offset or length is a DataFileException, never a
 * read from the wrong place or a huge allocation.
 * A file is never used before it is known to be whole. The first time a
 * process opens a file, it reads it through and checks its checksum
 * (about 40 MB for the package's own files, once for each worker), and
 * keeps only the file's device, inode, size and time, so a later open of
 * the same file costs one fstat. A file larger than LARGEST_READ_WHOLE,
 * such as a 701 MB file of leaked passwords, is read through once when it
 * is installed instead, by `scripts/zanentropy-data.php verify`, which
 * writes a stamp beside it (STAMP_SUFFIX); a worker then checks the
 * stamp against the file's size and time, the digest of its first
 * megabyte and its stored checksum. A file that fails either check
 * raises a DataFileException and is not read: no answer ever comes from
 * a damaged file. The small files read whole for each string are checked
 * every time they are read.
 */
final class DataFile
{
    public const int CHECKSUM_BYTES = 16;
    /** The largest file read through at its first open in a process; a larger one needs a stamp. */
    public const int LARGEST_READ_WHOLE = 64 << 20;
    /** What the stamp of a large file adds to its path. */
    public const string STAMP_SUFFIX = '.verified';
    /** How much of a large file's start its stamp holds a digest of. */
    private const int STAMPED_START = 1 << 20;

    /** @var array<string, string> The files found whole in this process, by path: the device, inode, size and time they had then. */
    private static array $verified = [];

    /**
     * @param resource $handle
     * @param int $size The file's size in bytes, its checksum included.
     */
    private function __construct(
        private $handle,
        public readonly string $path,
        public readonly int $size,
    ) {}

    /**
     * `$path`, open, with its header of `$headerBytes` checked to start
     * with `$name` and `$version`.
     *
     * @return array{self, string} The file and its header.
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
     * Reads the large file at `$path` through, and when its checksum
     * matches writes the stamp a worker checks it by; false when it does
     * not match, and no stamp is written. The stamp is written to a
     * temporary name and moved into place, so a worker never reads half
     * of one.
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

    /** Whether the stamp beside this file matches it. */
    private function stampMatches(int $modified): bool
    {
        $stamp = @file_get_contents(filename: $this->path . self::STAMP_SUFFIX);
        return $stamp !== false
            && hash_equals(
                known_string: $stamp,
                user_string: $this->stampLine(modified: $modified),
            );
    }

    /** The stamp of this file: its size, time, the digest of its first megabyte and its stored checksum. */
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

    /** Where the bytes before the checksum end. */
    public function bodyEnd(): int
    {
        return $this->size - self::CHECKSUM_BYTES;
    }

    /** The `$length` bytes from `$offset`, which must lie before the checksum. */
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

    /** Whether the file's checksum matches its bytes, read through once. */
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
     * A small file read whole, its checksum checked: the bytes before the
     * checksum.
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

    /** The checksum a file of `$bytes` ends with. */
    public static function checksumOf(string $bytes): string
    {
        return hash(algo: 'xxh128', data: $bytes, binary: true);
    }

    /** The big-endian u32 at `$at` in `$bytes`. */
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

    /** The big-endian u16 at `$at` in `$bytes`. */
    public static function unsigned16(string $bytes, int $at): int
    {
        return (
            (ord(character: $bytes[$at]) << 8)
                | ord(
                    character: $bytes[$at + 1],
                )
        );
    }

    /** The big-endian u64 at `$at` in `$bytes`, which must be below 2^63. */
    public static function unsigned64(string $bytes, int $at): int
    {
        return (
            (self::unsigned32(bytes: $bytes, at: $at) << 32)
                | self::unsigned32(bytes: $bytes, at: $at + 4)
        );
    }
}
