<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function ord;
use function strlen;
use function strpos;
use function substr;

/**
 * The words and names an attacker tries, as two tries read in place: one
 * of the words spelled forwards and one of the words spelled backwards, so
 * that "drowssap" is found as "password" read in reverse. Every word of
 * the measuring list and every name is here, 360,869 in all, each with
 * what guessing it costs and what its capitals cost; the generator's
 * passphrase words are marked.
 * The file, all integers big-endian:
 *     header, 64 bytes
 *          0  4  "ZEKT"
 *          4  2  version (2)
 *          6  1  the longest word, in characters
 *          7  1  reserved
 *          8  4  words and names
 *         12  4  words in the passphrase list
 *         16  4  reserved (0), so that a rebuild from the same lists is the same file
 *         20 15  the forward trie's root record
 *         35 12  the reversed trie's root record
 *         47  9  reserved
 *         56  8  the language tag, NUL padded
 *     blocks of children, one for each node that has children: the last
 *     byte of each child, in byte order, then each child's record; depth
 *     first, so the blocks a walk down one word reads lie close together
 *     a forward record, 15 bytes: flags u8 | cost code u16 | capital
 *     costs: lower case u8, capital first u8, all capitals u8 | where its
 *     children's block starts u32 | how many children u8 | which of the
 *     letters a to z are children, bit 0 for a, u32
 *     a reversed record, 12 bytes: flags u8 | cost code u16 | the same
 *     three links
 *     the checksum, 16 bytes (DataFile)
 * A node is a byte prefix of a word, so a character of several bytes
 * passes through nodes with no flags. A cost code is 2048 times the bits
 * of guessing the word, the cheaper of its place among passwords and its
 * place in books or the census; a capital cost is 16 times the bits of
 * that form's share of the word's uses. scripts/zanentropy-data.php
 * builds the file.
 * One measuring opens the file, reads the blocks its walks reach and
 * closes it; a node it reaches twice is read once. The letter mask lets a
 * walk stop at a node without reading its block when the next letter is
 * not one of its children.
 */
final class WordAndNameTrie
{
    public const string FILE = __DIR__ . '/data/en-words-and-names.trie';
    public const int VERSION = 2;
    public const int HEADER_BYTES = 64;
    public const int FORWARD_RECORD_BYTES = 15;
    public const int REVERSED_RECORD_BYTES = 12;
    // Where each field of a forward record starts.
    public const int FORWARD_FLAGS = 0;
    public const int FORWARD_COST_CODE = 1;
    public const int FORWARD_CAPITAL_FIRST = 4;
    public const int FORWARD_ALL_CAPITALS = 5;
    public const int FORWARD_CHILD_BLOCK = 6;
    public const int FORWARD_CHILD_COUNT = 10;
    public const int FORWARD_LETTER_MASK = 11;
    // Where each field of a reversed record starts.
    public const int REVERSED_CHILD_BLOCK = 3;
    public const int REVERSED_CHILD_COUNT = 7;
    public const int REVERSED_LETTER_MASK = 8;

    // The flags of a record, the same in both tries.
    /** The node spells the start of a word, or a whole word. */
    public const int IS_PREFIX = 1;
    /** The node spells a whole word. */
    public const int IS_WORD = 2;
    /** That word is a name and no ordinary word. */
    public const int IS_NAME_ONLY = 4;
    /** Forward only: the word is one the generator draws passphrases from. */
    public const int IN_PASSPHRASE_LIST = 64;
    /** Forward only: the word is one of the 3,000 whose pairs the word-pair file holds (WordPairFile). */
    public const int IN_SEQUENCE_VOCABULARY = 8;
    /** Forward only: the word's cost comes from its place in books or the census, not among passwords. */
    public const int COST_FROM_BOOKS = 128;

    // The flags of a word looked up in both tries at once (wordRecord()): the forward trie's, and the reversed trie's moved up a byte.
    public const int PREFIX_OF_REVERSED_WORD = 256;
    public const int REVERSED_WORD = 512;
    public const int REVERSED_NAME_ONLY = 1024;

    /** The longest word, in characters. */
    public readonly int $longestWord;
    /** How many words the passphrase list has. */
    public readonly int $passphraseWords;

    /** The file's header, which holds the roots' records. */
    private string $header;

    /**
     * @var array<string, array{0: ?list<int>, 1: ?list<int>, 2: ?array{int, float, float, float, float, float}}>
     *     Each string looked up in the measuring under way: its node in the forward trie, its node in the reversed trie (each
     *     [flags, cost code, child block, children, letter mask] and, forward, the three capital costs after the cost code),
     *     and its word record.
     */
    private array $looked = [];

    /** @var array<int, string> Each block of children read in the measuring under way, by where it starts. */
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

    /** The file, open for one measuring. */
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

    /** Closes the file and lets go of everything read from it. */
    public function close(): void
    {
        $this->file->close();
        $this->looked = [];
        $this->blocks = [];
    }

    /** Whether the file's checksum matches its bytes; reads the whole file once. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /**
     * What both tries know of `$key`, a lower-case string: its flags (the
     * forward trie's, and the reversed trie's moved up a byte), the
     * bits of guessing it as a word, the bits of guessing it as a word
     * read backwards, and the bits of its lower-case, capital-first and
     * all-capitals forms; null when neither trie has it.
     *
     * @return ?array{int, float, float, float, float, float}
     */
    public function wordRecord(string $key): ?array
    {
        $nodes = $this->looked[$key] ?? $this->lookUp(key: $key);
        if ($nodes[2] !== null || ($nodes[0] === null && $nodes[1] === null)) {
            return $nodes[2];
        }
        $forward = $nodes[0];
        $reversed = $nodes[1];
        $flags = ($forward[0] ?? 0) | (($reversed[0] ?? 0) << 8);
        if ($flags === 0) {
            // A node inside a character of several bytes: no string ends there.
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
     * Whether `$key` spells the start of a word, or a whole word, read
     * forwards: the test a walk that follows typed letters makes.
     */
    public function startsAWord(string $key): bool
    {
        $nodes = $this->looked[$key] ?? $this->lookUp(key: $key);
        return (
            $nodes[0] !== null
                && ($nodes[0][0] & (self::IS_PREFIX | self::IS_WORD)) !== 0
        );
    }

    /**
     * The forward trie's root record, for a walk that reads records where
     * they lie: the string that holds it and where in it the record starts.
     * A record's fields are at the offsets below, so a walk reads only the
     * bytes it needs.
     *
     * @return array{string, int}
     */
    public function forwardRoot(): array
    {
        return [$this->header, 20];
    }

    /**
     * The block of children of the forward record at `$at` in `$records`
     * (its children's bytes, then their records), read once in a
     * measuring; empty when it has no children. Child k's record starts at
     * children + k times FORWARD_RECORD_BYTES.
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
     * The reversed trie's root record, as forwardRoot() gives the forward
     * one.
     *
     * @return array{string, int}
     */
    public function reversedRoot(): array
    {
        return [$this->header, 35];
    }

    /** The block of children of the reversed record at `$at` in `$records`, as forwardChildren() gives a forward one. */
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

    /** Where in the file the block of children of the forward record at `$at` in `$records` starts. */
    public static function forwardChildrenStart(string $records, int $at): int
    {
        return DataFile::unsigned32(
            bytes: $records,
            at: $at + self::FORWARD_CHILD_BLOCK,
        );
    }

    /**
     * Where the record of the child whose last byte is `$byte` starts in
     * `$block`, a block of `$children` children with records of
     * `$recordBytes`. The caller knows the child is there (the letter mask
     * said so), so a block without it is a damaged file.
     */
    public static function childRecordAt(
        string $block,
        int $children,
        string $byte,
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

    /**
     * Whether the forward record at `$at` in `$records` has the letter
     * numbered `$letter` (0 for a) among its children.
     */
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
     * The nodes of `$key` in both tries, found from those of the string
     * one character shorter, and remembered for the measuring under way.
     *
     * @return array{0: ?list<int>, 1: ?list<int>, 2: null}
     */
    private function lookUp(string $key): array
    {
        $length = strlen(string: $key);
        // The last character starts at the last byte that is not a UTF-8 continuation byte.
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
     * The child of `$node` whose last byte is `$byte`, or null. The block
     * is read only when the letter mask does not already say no.
     *
     * @param list<int> $node
     *
     * @return ?list<int>
     */
    private function child(
        array $node,
        string $byte,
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
     * A forward record as [flags, cost code, lower case, capital first,
     * all capitals, child block, children, letter mask].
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
     * A reversed record as [flags, cost code, child block, children,
     * letter mask].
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
