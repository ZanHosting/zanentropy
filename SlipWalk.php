<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use ZanHosting\ZanEntropy\_enum\PlaceInWord;
use ZanHosting\ZanEntropy\_enum\SlipKind;
use ZanHosting\ZanEntropy\_enum\SpellingSlip;
use ZanHosting\ZanEntropy\_enum\WordCostSource;
use function array_slice;
use function implode;
use function ord;
use function round;
use function str_contains;
use function strlen;

/**
 * Trie walks from a single start position after applying a typing slip,
 * tracking the cheapest matching word for each spanned substring
 * (`WordPieceFinder`).
 *
 * @internal
 */
final class SlipWalk
{
    /** Minimum typed letters required for a single-slip match. */
    public const int TYPED_LETTERS = 4;
    /** Minimum dictionary word length checked for slips. */
    public const int WORD_LETTERS = 5;
    /** Fallback cost for unmeasured slips: matches the costliest measured slip. */
    private const float UNMEASURED_SLIP = 17.6;

    /** @var array<int, CandidatePiece> Cheapest word matched from this start position, keyed by end index in discovery order. */
    public array $cheapest = [];

    /** @var array<int, array{CapitalPattern, int, int}> Capitalization metadata for each substring starting here, keyed by end index. */
    private array $capitals = [];

    /**
     * @param list<string> $characters
     * @param array<int, ?string> $lowered Lowercase character when it is a letter, otherwise null.
     * @param array<string, list<array{int, string, int, string}>> $reached Words reached from each walk, keyed by start node and next typed letter (shared across all starts).
     */
    public function __construct(
        private readonly OpenDataFiles $files,
        #[SensitiveParameter] private readonly array $characters,
        #[SensitiveParameter] private readonly array $lowered,
        private readonly int $begin,
        private readonly int $longestWord,
        #[SensitiveParameter] private array &$reached,
    ) {}

    /**
     * Finds slips at the first letter of a word using the reversed trie rather
     * than trying all 26 starting letters forward: deleted first letter
     * (doubled or non-doubled), substituted first letter, or inserted leading
     * letter. `$suffixes` maps each start/end pair to the reversed trie record
     * of what was typed between them, so candidate words are that node's children.
     *
     * @param array<int, array<int, array{string, int}>> $suffixes
     */
    public function firstLetterSlips(array $suffixes): void
    {
        $begin = $this->begin;
        $first = $this->lowered[$begin];
        // Deleted first letter: the dictionary word is one letter followed by what was typed.
        foreach ($suffixes[$begin] ?? [] as $end => [$records, $at]) {
            if ($end - $begin < self::TYPED_LETTERS) {
                continue;
            }
            $typed = implode(
                separator: '',
                array: array_slice(
                    array: $this->lowered,
                    offset: $begin,
                    length: $end - $begin,
                ),
            );
            foreach ($this->wordsEndingWith(records: $records, at: $at) as $letter) {
                $this->keepFound(
                    word: $letter . $typed,
                    end: $end,
                    slipKind: $letter === $first
                        ? SlipKind::DOUBLED_LETTER_LEFT_OUT
                        : SlipKind::LETTER_LEFT_OUT,
                );
            }
        }
        // Substituted first letter, or an extra letter inserted before the word.
        foreach ($suffixes[$begin + 1] ?? [] as $end => [$records, $at]) {
            $typed = implode(
                separator: '',
                array: array_slice(
                    array: $this->lowered,
                    offset: $begin + 1,
                    length: $end - $begin - 1,
                ),
            );
            if ($end - $begin >= self::WORD_LETTERS) {
                foreach ($this->wordsEndingWith(records: $records, at: $at) as $letter) {
                    if ($letter === $first) {
                        continue;
                    }
                    $isNeighbor = str_contains(
                        haystack: KeyboardLayout::NEIGHBORING_LETTERS[$letter],
                        needle: $first,
                    );
                    $this->keepFound(
                        word: $letter . $typed,
                        end: $end,
                        slipKind: $isNeighbor
                            ? SlipKind::NEIGHBORING_KEY
                            : SlipKind::OTHER_LETTER,
                    );
                }
            }
            $isTypedAWord =
                $end - $begin - 1 >= self::WORD_LETTERS
                && (ord(character: $records[$at]) & WordAndNameTrie::IS_WORD)
                    !== 0;
            if ($isTypedAWord) {
                $this->keepFound(
                    word: $typed,
                    end: $end,
                    slipKind: SlipKind::LETTER_PUT_IN,
                );
            }
        }
    }

    /**
     * Returns all letters `a`–`z` that form a valid word when prepended to the
     * reversed string spelled by the record at `$at` in `$records`.
     *
     * @return list<string>
     */
    private function wordsEndingWith(string $records, int $at): array
    {
        $children = ord(
            character: $records[$at + WordAndNameTrie::REVERSED_CHILD_COUNT],
        );
        if ($children === 0) {
            return [];
        }
        $block = $this->files->words->reversedChildren(
            records: $records,
            at: $at,
        );
        $letters = [];
        for ($child = 0; $child < $children; $child++) {
            $letter = $block[$child];
            $code = ord(character: $letter);
            $isWord =
                $code >= 97
                && $code <= 122
                && (
                    ord(
                        character: $block[$children
                            + (
                                $child
                                * WordAndNameTrie::REVERSED_RECORD_BYTES
                            )],
                    ) & WordAndNameTrie::IS_WORD
                ) !== 0;
            if ($isWord) {
                $letters[] = $letter;
            }
        }
        return $letters;
    }

    /** Records a matched word by spelling, priced from the dictionary file. */
    private function keepFound(#[SensitiveParameter] string $word, int $end, SlipKind $slipKind): void
    {
        $record = $this->files->words->wordRecord(key: $word);
        if ($record === null || !($record[0] & WordAndNameTrie::IS_WORD)) {
            return;
        }
        $this->keepWord(
            word: $word,
            end: $end,
            slipKind: $slipKind,
            slipAt: 0,
            flags: $record[0],
            costBits: $record[1],
            capitalFirstShare: $record[4],
            allCapitalsShare: $record[5],
        );
    }

    /**
     * Follows typed letters from `$next` onward starting at forward record `$at`
     * in `$records` (file node `$node`, spelling `$key`) after slip `$slipKind`
     * at letter position `$slipAt`, keeping each sufficiently long word that is
     * cheaper than prior matches for its span. Because continuation from a given
     * node and next letter is identical across starting positions (e.g., a
     * substitution at position 0 of one start equals a deletion at position 0
     * of the next), each continuation is traversed once and cached.
     */
    public function follow(
        string $records,
        int $at,
        int $node,
        #[SensitiveParameter] string $key,
        int $next,
        SlipKind $slipKind,
        int $slipAt,
    ): void {
        $words =
            $this->reached[$node . ':' . $next] ??= $this->wordsReached(
                records: $records,
                at: $at,
                key: $key,
                next: $next,
            );
        foreach ($words as [$end, $wordRecords, $wordAt, $word]) {
            if ($end - $this->begin >= self::TYPED_LETTERS) {
                $this->keep(
                    records: $wordRecords,
                    at: $wordAt,
                    key: $word,
                    end: $end,
                    slipKind: $slipKind,
                    slipAt: $slipAt,
                );
            }
        }
    }

    /**
     * Returns words of at least five letters reached by following typed letters
     * from `$next` onward starting at forward record `$at` in `$records`
     * (spelling `$key`), each as `[endIndex, records, offset, word]`.
     *
     * @return list<array{int, string, int, string}>
     */
    private function wordsReached(
        string $records,
        int $at,
        #[SensitiveParameter] string $key,
        int $next,
    ): array {
        $words = $this->files->words;
        $reached = [];
        while (true) {
            $keyLength = strlen(string: $key);
            if (
                $keyLength >= self::WORD_LETTERS
                && (
                    ord(
                        character: $records[$at],
                    ) & WordAndNameTrie::IS_WORD
                ) !== 0
            ) {
                $reached[] = [$next, $records, $at, $key];
            }
            if ($keyLength >= $this->longestWord) {
                return $reached;
            }
            $typed = $this->lowered[$next] ?? null;
            if ($typed === null) {
                return $reached;
            }
            $letter = ord(character: $typed) - 97;
            $hasLetter =
                (
                    ord(
                        character: $records[$at
                        + WordAndNameTrie::FORWARD_LETTER_MASK
                        + 3
                            - ($letter >> 3)],
                    ) >> ($letter & 7)
                ) & 1;
            if ($hasLetter === 0) {
                return $reached;
            }
            $children = ord(
                character: $records[$at + WordAndNameTrie::FORWARD_CHILD_COUNT],
            );
            $records = $words->forwardChildren(records: $records, at: $at);
            $at = WordAndNameTrie::childRecordAt(
                block: $records,
                children: $children,
                byte: $typed,
                recordBytes: WordAndNameTrie::FORWARD_RECORD_BYTES,
            );
            $key .= $typed;
            $next++;
        }
    }

    /** Records the word at forward record `$at` in `$records` if it is the cheapest match for its span. */
    private function keep(
        string $records,
        int $at,
        #[SensitiveParameter] string $key,
        int $end,
        SlipKind $slipKind,
        int $slipAt,
    ): void {
        $this->keepWord(
            word: $key,
            end: $end,
            slipKind: $slipKind,
            slipAt: $slipAt,
            flags: ord(character: $records[$at]),
            costBits: (
                (
                    ord(
                        character: $records[$at
                            + WordAndNameTrie::FORWARD_COST_CODE],
                    ) << 8
                )
                | ord(
                    character: $records[$at
                        + WordAndNameTrie::FORWARD_COST_CODE
                        + 1],
                )
            ) / 2048,
            capitalFirstShare: ord(
                character: $records[$at
                    + WordAndNameTrie::FORWARD_CAPITAL_FIRST],
            ) / 16,
            allCapitalsShare: ord(
                character: $records[$at
                    + WordAndNameTrie::FORWARD_ALL_CAPITALS],
            ) / 16,
        );
    }

    /**
     * Records `$word` (ending at exclusive index `$end`) if it is the cheapest
     * match for its span, priced from its slip cost, dictionary flags, word
     * cost, and capitalization shares.
     */
    private function keepWord(
        #[SensitiveParameter] string $word,
        int $end,
        SlipKind $slipKind,
        int $slipAt,
        int $flags,
        float $costBits,
        float $capitalFirstShare,
        float $allCapitalsShare,
    ): void {
        $key = $word;
        $keyLength = strlen(string: $key);
        if ($slipAt === 0) {
            $place = PlaceInWord::START;
        } elseif ($slipKind->addsLetter()) {
            $place = $slipAt >= $keyLength
                ? PlaceInWord::END
                : PlaceInWord::INSIDE;
        } else {
            $place =
                $slipAt + ($slipKind === SlipKind::LETTERS_SWAPPED ? 1 : 0)
                >= $keyLength - 1
                    ? PlaceInWord::END
                    : PlaceInWord::INSIDE;
        }
        // Deleting one of a doubled first or last letter had at most one measured pair (once at -2.62 bits), so price it like deleting any other letter at that position.
        $isThinlyMeasured =
            $slipKind === SlipKind::DOUBLED_LETTER_LEFT_OUT
            && $place !== PlaceInWord::INSIDE;
        $slip = SpellingSlip::of(
            kind: $isThinlyMeasured
                ? SlipKind::LETTER_LEFT_OUT
                : $slipKind,
            place: $place,
        );
        $prices = $this->files->patternPrices;
        $slipBits = $prices->bits(key: PatternPriceFile::SLIP . $slip->value);
        if ($slipBits === null) {
            $slip = SpellingSlip::of(
                kind: SlipKind::LETTER_LEFT_OUT,
                place: $place,
            );
            $slipBits =
                $prices->bits(
                    key: PatternPriceFile::SLIP . $slip->value,
                ) ?? self::UNMEASURED_SLIP;
        }
        $this->capitals[$end] ??= CapitalLetters::pattern(
            characters: array_slice(
                array: $this->characters,
                offset: $this->begin,
                length: $end - $this->begin,
            ),
        );
        [$pattern, $letters, $capitals] = $this->capitals[$end];
        $capitalBits = CapitalLetters::bits(
            pattern: $pattern,
            letters: $letters,
            capitals: $capitals,
            capitalFirstShare: $capitalFirstShare,
            allCapitalsShare: $allCapitalsShare,
        );
        $bits = $costBits + $capitalBits + $slipBits;
        if (
            isset($this->cheapest[$end])
            && $this->cheapest[$end]->bits <= $bits
        ) {
            return;
        }
        $this->cheapest[$end] = new CandidatePiece(
            begin: $this->begin,
            end: $end,
            kind: $flags
            & WordAndNameTrie::IS_NAME_ONLY
                ? PieceKind::NAME
                : PieceKind::WORD,
            text: implode(
                separator: '',
                array: array_slice(
                    array: $this->characters,
                    offset: $this->begin,
                    length: $end - $this->begin,
                ),
            ),
            bits: $bits,
            readAs: $key,
            rank: (int)round(num: 2 ** $costBits),
            rankBits: $costBits,
            costSource: $flags & WordAndNameTrie::COST_FROM_BOOKS
                ? WordCostSource::BOOKS_OR_CENSUS
                : WordCostSource::PASSWORD_USE,
            capitals: $pattern,
            capitalBits: round(num: $capitalBits, precision: 2),
            slip: $slip,
            slipBits: $slipBits,
        );
    }
}
