<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function ord;
use function strlen;
use function strpos;
use function substr;

/**
 * Dual binary trie of words and names tried by attackers: a forward trie and a
 * reversed trie (so "drowssap" matches "password" reversed). Contains all
 * 360,869 measuring-list words and names with guess costs, capitalization
 * costs, and passphrase-list markers.
 *
 * File format (all integers big-endian):
 *     header, 64 bytes
 *          0  4  "ZEKT"
 *          4  2  version (2)
 *          6  1  longest word length, in characters
 *          7  1  reserved
 *          8  4  total words and names
 *         12  4  passphrase word count
 *         16  4  reserved (0) for deterministic rebuilds
 *         20 15  forward trie root record
 *         35 12  reversed trie root record
 *         47  9  reserved
 *         56  8  language tag, NUL-padded
 *     child blocks (one per internal node): sorted child bytes followed by
 *     each child's record; laid out depth-first for cache locality
 *     forward record (15 bytes): flags u8 | cost code u16 | capital costs
 *     (lowercase u8, capital-first u8, all-caps u8) | child block offset u32 |
 *     child count u8 | a–z child bitmask (bit 0 = a) u32
 *     reversed record (12 bytes): flags u8 | cost code u16 | same three links
 *     checksum: 16 bytes (DataFile)
 *
 * Nodes represent UTF-8 byte prefixes, so multi-byte characters pass through
 * intermediate nodes without flags. Cost codes store 2048 * bits (cheaper of
 * password rank and corpus/census rank); capital costs store 16 * bits of
 * each form's share. Built by `scripts/zanentropy-data.php`. A single
 * measurement opens the file, caches visited blocks, and closes it; the
 * letter bitmask avoids disk reads when the next letter has no child.
 *
 * @internal
 */
final class WordAndNameTrie
{
    public const string FILE = __DIR__ . '/data/en-words-and-names.trie';
    public const int VERSION = 2;
    public const int HEADER_BYTES = 64;
    public const int FORWARD_RECORD_BYTES = 15;
    public const int REVERSED_RECORD_BYTES = 12;
    // Byte offsets for fields within a forward record.
    public const int FORWARD_FLAGS = 0;
    public const int FORWARD_COST_CODE = 1;
    public const int FORWARD_CAPITAL_FIRST = 4;
    public const int FORWARD_ALL_CAPITALS = 5;
    public const int FORWARD_CHILD_BLOCK = 6;
    public const int FORWARD_CHILD_COUNT = 10;
    public const int FORWARD_LETTER_MASK = 11;
    // Byte offsets for fields within a reversed record.
    public const int REVERSED_CHILD_BLOCK = 3;
    public const int REVERSED_CHILD_COUNT = 7;
    public const int REVERSED_LETTER_MASK = 8;

    // Record flag bits (shared between both tries).
    /** Node is a prefix of a word or a complete word. */
    public const int IS_PREFIX = 1;
    /** Node represents a complete word. */
    public const int IS_WORD = 2;
    /** Word is a proper name rather than a common word. */
    public const int IS_NAME_ONLY = 4;
    /** Forward only: word is in the generator's passphrase list. */
    public const int IN_PASSPHRASE_LIST = 64;
    /** Forward only: word is one of the 3,000 included in the word-pair file (`WordPairFile`). */
    public const int IN_SEQUENCE_VOCABULARY = 8;
    /** Forward only: word cost comes from corpus/census frequency rather than leaked passwords. */
    public const int COST_FROM_BOOKS = 128;

    // Combined flags returned by wordRecord(): forward flags in the low byte, reversed flags shifted up 8 bits.
    public const int PREFIX_OF_REVERSED_WORD = 256;
    public const int REVERSED_WORD = 512;
    public const int REVERSED_NAME_ONLY = 1024;

    /** Longest word length, in characters. */
    public readonly int $longestWord;
    /** Number of words in the passphrase list. */
    public readonly int $passphraseWords;

    /** Raw file header containing both root records. */
    private string $header;

    /**
     * @var array<string, array{0: ?list<int>, 1: ?list<int>, 2: ?array{int, float, float, float, float, float}}>
     *     Cached lookup results for the current measurement: forward node, reversed node (each
     *     `[flags, cost code, child block, children, letter mask]`, plus three capital costs in the
     *     forward node), and combined word record.
     */
    private array $looked = [];

    /** @var array<int, string> Child blocks cached for the current measurement, keyed by file offset. */
    private array $blocks = [];

    private function __construct(private DataFile $file, string $header)
    {
        $this->header = $header;
        $this->longestWord = ord(character: $header[6]);
        $this->passphraseWords = DataFile::unsigned32(bytes: $header, at: 12);
        $fits =
            $this->longestWord >= 1
            && DataFile::unsigned32(
                bytes: $header,
                at: 8,
            ) > 0
            && $this->passphraseWords >= 2;
        if (!$fits) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's words and names {$file->path} have a header that does not fit them",
            );
        }
        $forwardRoot = self::forwardNode(
            record: substr(
                string: $header,
                offset: 20,
                length: self::FORWARD_RECORD_BYTES,
            ),
        );
        $reversedRoot = self::reversedNode(
            record: substr(
                string: $header,
                offset: 35,
                length: self::REVERSED_RECORD_BYTES,
            ),
        );
        $this->looked[''] = [$forwardRoot, $reversedRoot, null];
    }

    /** Opens the trie file for a single measurement. */
    public static function open(): self
    {
        [$file, $header] = DataFile::open(
            path: self::FILE,
            name: 'ZEKT',
            version: self::VERSION,
            headerBytes: self::HEADER_BYTES,
        );
        return new self(file: $file, header: $header);
    }

    /** Closes the file and releases all cached blocks and lookups. */
    public function close(): void
    {
        $this->file->close();
        $this->looked = [];
        $this->blocks = [];
    }

    /** Verifies the file's checksum by reading the entire file once. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /**
     * Returns combined metadata for lowercase `$key` across both tries: flags
     * (forward flags in the low byte, reversed flags shifted up 8 bits),
     * forward word cost in bits, reversed word cost in bits, and lowercase,
     * capital-first, and all-caps costs in bits; returns null if absent from
     * both tries.
     *
     * @return ?array{int, float, float, float, float, float}
     */
    public function wordRecord(#[SensitiveParameter] string $key): ?array
    {
        $nodes = $this->looked[$key] ?? $this->lookUp(key: $key);
        if ($nodes[2] !== null || ($nodes[0] === null && $nodes[1] === null)) {
            return $nodes[2];
        }
        $forward = $nodes[0];
        $reversed = $nodes[1];
        $flags = ($forward[0] ?? 0) | (($reversed[0] ?? 0) << 8);
        if ($flags === 0) {
            // Intermediate node inside a multi-byte UTF-8 character; no word ends here.
            return null;
        }
        $record = $forward === null
            ? [$flags, 0.0, $reversed[1] / 2048, 0.0, 0.0, 0.0]
            : [
                $flags,
                $forward[1] / 2048,
                ($reversed[1] ?? 0) / 2048,
                $forward[2] / 16,
                $forward[3] / 16,
                $forward[4] / 16,
            ];
        $this->looked[$key][2] = $record;
        return $record;
    }

    /**
     * Returns true if `$key` is a forward prefix or complete word (used when
     * walking typed letters).
     */
    public function startsAWord(#[SensitiveParameter] string $key): bool
    {
        $nodes = $this->looked[$key] ?? $this->lookUp(key: $key);
        return (
            $nodes[0] !== null
                && ($nodes[0][0] & (self::IS_PREFIX | self::IS_WORD)) !== 0
        );
    }

    /**
     * Returns the forward trie's root record as `[buffer, offset]` for zero-copy
     * walks reading fields directly at the offsets defined above.
     *
     * @return array{string, int}
     */
    public function forwardRoot(): array
    {
        return [$this->header, 20];
    }

    /**
     * Returns the cached child block for the forward record at `$at` in
     * `$records` (child bytes followed by their records), or empty if it has no
     * children. Child k's record begins at `$children + k * FORWARD_RECORD_BYTES`.
     */
    public function forwardChildren(string $records, int $at): string
    {
        $children = ord(character: $records[$at + self::FORWARD_CHILD_COUNT]);
        if ($children === 0) {
            return '';
        }
        $blockStart = DataFile::unsigned32(
            bytes: $records,
            at: $at + self::FORWARD_CHILD_BLOCK,
        );
        return (
            $this->blocks[$blockStart] ?? $this->readBlock(
                start: $blockStart,
                length: $children * (1 + self::FORWARD_RECORD_BYTES),
            )
        );
    }

    /**
     * Returns the reversed trie's root record as `[buffer, offset]`, matching
     * `forwardRoot()`.
     *
     * @return array{string, int}
     */
    public function reversedRoot(): array
    {
        return [$this->header, 35];
    }

    /** Returns the cached child block for the reversed record at `$at` in `$records`, matching `forwardChildren()`. */
    public function reversedChildren(string $records, int $at): string
    {
        $children = ord(character: $records[$at + self::REVERSED_CHILD_COUNT]);
        if ($children === 0) {
            return '';
        }
        $blockStart = DataFile::unsigned32(
            bytes: $records,
            at: $at + self::REVERSED_CHILD_BLOCK,
        );
        return (
            $this->blocks[$blockStart] ?? $this->readBlock(
                start: $blockStart,
                length: $children * (1 + self::REVERSED_RECORD_BYTES),
            )
        );
    }

    /** Returns the file offset where the forward record's child block starts. */
    public static function forwardChildrenStart(string $records, int $at): int
    {
        return DataFile::unsigned32(
            bytes: $records,
            at: $at + self::FORWARD_CHILD_BLOCK,
        );
    }

    /**
     * Finds the byte offset of the child matching `$byte` in `$block` (with
     * `$children` entries of `$recordBytes` each). Callers check the letter
     * bitmask first, so a missing child indicates a corrupt file.
     */
    public static function childRecordAt(
        string $block,
        int $children,
        #[SensitiveParameter] string $byte,
        int $recordBytes,
    ): int {
        $index = strpos(haystack: $block, needle: $byte);
        if ($index === false || $index >= $children) {
            throw new DataFileException(
                message: 'ZanEntropy found a letter mask that names a missing child in '
                    . self::FILE,
            );
        }
        return $children + ($index * $recordBytes);
    }

    /** Returns true if the forward record at `$at` in `$records` has letter `$letter` (0 for `a`) among its children. */
    public static function forwardHasLetter(
        string $records,
        int $at,
        int $letter,
    ): bool {
        return (
            (
                (
                    ord(
                        character: $records[$at
                        + self::FORWARD_LETTER_MASK
                        + 3
                            - ($letter >> 3)],
                    ) >> ($letter & 7)
                ) & 1
            ) === 1
        );
    }

    /**
     * Looks up `$key` in both tries by extending the cached nodes for `$key`
     * minus its last character, caching the result for the current measurement.
     *
     * @return array{0: ?list<int>, 1: ?list<int>, 2: null}
     */
    private function lookUp(#[SensitiveParameter] string $key): array
    {
        $length = strlen(string: $key);
        // The last character begins at the last non-continuation UTF-8 byte.
        $start = $length - 1;
        while ($start > 0 && (ord(character: $key[$start]) & 0xC0) === 0x80) {
            $start--;
        }
        $parentKey = substr(string: $key, offset: 0, length: $start);
        $parent = $this->looked[$parentKey] ?? $this->lookUp(key: $parentKey);
        $forward = $parent[0];
        $reversed = $parent[1];
        for ($at = $start; $at < $length; $at++) {
            $byte = $key[$at];
            if ($forward !== null) {
                $forward = $this->child(
                    node: $forward,
                    byte: $byte,
                    recordBytes: self::FORWARD_RECORD_BYTES,
                    forward: true,
                );
            }
            if ($reversed !== null) {
                $reversed = $this->child(
                    node: $reversed,
                    byte: $byte,
                    recordBytes: self::REVERSED_RECORD_BYTES,
                    forward: false,
                );
            }
        }
        return $this->looked[$key] = [$forward, $reversed, null];
    }

    /**
     * Returns the child of `$node` matching `$byte`, or null. Skips reading
     * the child block when the letter bitmask rules it out.
     *
     * @param list<int> $node
     *
     * @return ?list<int>
     */
    private function child(
        array $node,
        #[SensitiveParameter] string $byte,
        int $recordBytes,
        bool $forward,
    ): ?array {
        $links = $forward ? 5 : 2;
        $children = $node[$links + 1];
        if ($children === 0) {
            return null;
        }
        $code = ord(character: $byte);
        $isLetter = $code >= 97 && $code <= 122;
        if ($isLetter && ($node[$links + 2] & (1 << ($code - 97))) === 0) {
            return null;
        }
        $blockStart = $node[$links];
        $block = $this->blocks[$blockStart] ?? $this->readBlock(
            start: $blockStart,
            length: $children * (1 + $recordBytes),
        );
        $index = strpos(haystack: $block, needle: $byte);
        if ($index === false || $index >= $children) {
            return null;
        }
        $record = substr(
            string: $block,
            offset: $children + ($index * $recordBytes),
            length: $recordBytes,
        );
        return $forward
            ? self::forwardNode(record: $record)
            : self::reversedNode(record: $record);
    }

    private function readBlock(int $start, int $length): string
    {
        return $this->blocks[$start] = $this->file->read(
            offset: $start,
            length: $length,
        );
    }

    /**
     * Decodes a forward record as `[flags, cost code, lowercase, capital-first,
     * all-caps, child block, children, letter mask]`.
     *
     * @return list<int>
     */
    private static function forwardNode(string $record): array
    {
        return [
            ord(character: $record[0]),
            (ord(character: $record[1]) << 8) | ord(character: $record[2]),
            ord(character: $record[3]),
            ord(character: $record[4]),
            ord(character: $record[5]),
            DataFile::unsigned32(bytes: $record, at: 6),
            ord(character: $record[10]),
            DataFile::unsigned32(bytes: $record, at: 11),
        ];
    }

    /**
     * Decodes a reversed record as `[flags, cost code, child block, children,
     * letter mask]`.
     *
     * @return list<int>
     */
    private static function reversedNode(string $record): array
    {
        return [
            ord(character: $record[0]),
            (ord(character: $record[1]) << 8) | ord(character: $record[2]),
            DataFile::unsigned32(bytes: $record, at: 3),
            ord(character: $record[7]),
            DataFile::unsigned32(bytes: $record, at: 8),
        ];
    }
}
