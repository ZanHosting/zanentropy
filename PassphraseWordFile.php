<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function rtrim;

/**
 * Random-access word list for generated passphrases: 8,192 plain English words
 * of 3 to 8 letters, selected from the top of the measuring list and manually
 * screened (no names, archaic forms, duplicate plurals, offensive words, or
 * look-alike pairs such as "cl" and "d").
 *
 * File format ("ZEPW" version 1): "ZEPW", version u16, word byte width u8 (8),
 * reserved u8, word count u32; followed by each word space-padded to 8 bytes
 * (so the n-th word starts at offset 12 + 8*n and reads 8 bytes), then the
 * 16-byte checksum (DataFile). Built by `scripts/zanentropy-data.php`.
 *
 * @internal
 */
final class PassphraseWordFile
{
    public const string FILE = __DIR__ . '/data/en-passphrase-words.bin';
    public const int VERSION = 1;
    /** Fixed byte width allocated per word. */
    public const int WORD_BYTES = 8;
    public const int HEADER_BYTES = 12;

    /** Total number of words in the list. */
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

    /** Returns the number of words recorded in the file header. */
    public static function count(): int
    {
        $list = self::open();
        $words = $list->words;
        $list->close();
        return $words;
    }

    /** Opens the word list file for a single generation call. */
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

    /** Returns true if the file's checksum matches its contents. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /** Returns the word at zero-based `$index`. */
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
