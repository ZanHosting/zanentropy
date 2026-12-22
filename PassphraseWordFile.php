<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function rtrim;

/**
 * The words the generator draws passphrases from, read in place: 8,192
 * plain English words of 3 to 8 letters, picked from the top of the
 * measuring list by rule and screened by reading (no names, old forms,
 * plurals of a word kept, words that offend, or two words that differ
 * only by letters that look alike when typed, such as "cl" and "d").
 * The file, format "ZEPW" version 1: "ZEPW", version u16, letters a word
 * has room for u8 (8), reserved u8, words u32; then each word padded with
 * spaces to 8 letters, so the n-th word starts at 12 + 8 n and a draw
 * reads 8 bytes; then the checksum (DataFile). scripts/zanentropy-data.php
 * builds the file from the list as text.
 */
final class PassphraseWordFile
{
    public const string FILE = __DIR__ . '/data/en-passphrase-words.bin';
    public const int VERSION = 1;
    /** The letters a word has room for. */
    public const int WORD_BYTES = 8;
    public const int HEADER_BYTES = 12;

    /** How many words the list has. */
    public readonly int $words;

    private function __construct(private DataFile $file, string $header)
    {
        $this->words = DataFile::unsigned32(bytes: $header, at: 8);
        $fits =
            ord(character: $header[6]) === self::WORD_BYTES
            && $this->words >= 2
            && self::HEADER_BYTES + ($this->words * self::WORD_BYTES)
            === $file->bodyEnd();
        if (!$fits) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's passphrase words {$file->path} have a header that does not fit them",
            );
        }
    }

    /** How many words the list has, from its header. */
    public static function count(): int
    {
        $list = self::open();
        $words = $list->words;
        $list->close();
        return $words;
    }

    /** The file, open for one making. */
    public static function open(): self
    {
        [$file, $header] = DataFile::open(
            path: self::FILE,
            name: 'ZEPW',
            version: self::VERSION,
            headerBytes: self::HEADER_BYTES,
        );
        return new self(file: $file, header: $header);
    }

    public function close(): void
    {
        $this->file->close();
    }

    /** Whether the file's checksum matches its bytes. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /** The word at `$index`, the first 0. */
    public function word(int $index): string
    {
        if ($index < 0 || $index >= $this->words) {
            throw new DataFileException(
                message: "ZanEntropy's passphrase words have no word {$index}",
            );
        }
        return rtrim(
            string: $this->file->read(
                offset: self::HEADER_BYTES
                    + ($index * self::WORD_BYTES),
                length: self::WORD_BYTES,
            ),
            characters: ' ',
        );
    }
}
