<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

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
 * The walks after a slip from one start in a string: each follows the
 * typed letters through the words from where the slip left it, and the
 * cheapest word found for each stretch is kept (WordPieceFinder).
 */
final class SlipWalk
{
    /** The fewest letters typed for a word one slip away. */
    public const int TYPED_LETTERS = 4;
    /** The shortest word a slip is looked for in. */
    public const int WORD_LETTERS = 5;
    /** A slip nobody measured: the dearest measured one. */
    private const float UNMEASURED_SLIP = 17.6;

    /** @var array<int, CandidatePiece> The cheapest word found for each stretch from the start, by where it ends, in the order first found. */
    public array $cheapest = [];

    /** @var array<int, array{CapitalPattern, int, int}> The capitals of each stretch from the start, by where it ends. */
    private array $capitals = [];

    /**
     * @param list<string> $characters
     * @param array<int, ?string> $lowered Each character in lower case when it is a letter, else null.
     * @param array<string, list<array{int, string, int, string}>> $reached The words each walk reached, by the node it started from and the next letter typed, for every start of the string.
     */
    public function __construct(
        private readonly OpenDataFiles $files,
        private readonly array $characters,
        private readonly array $lowered,
        private readonly int $begin,
        private readonly int $longestWord,
        private array &$reached,
    ) {}

    /**
     * The slips at the word's first letter, found from the words read
     * backwards rather than by walking forwards from each of the 26
     * letters a word could start with: the letter left out (one of a
     * doubled letter, or another), replaced by the letter typed, or a
     * letter put in before the word. `$suffixes` holds, for each place and
     * each end after it, the reversed record of what was typed between, so
     * the words that end with what was typed are that record's children.
     *
     * @param array<int, array<int, array{string, int}>> $suffixes
     */
    public function firstLetterSlips(array $suffixes): void
    {
        $begin = $this->begin;
        $first = $this->lowered[$begin];
        // The word's first letter left out: the word is a letter and then what was typed.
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
        // The first letter replaced by the one typed, or a letter put in before the word.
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
                    $isNeighbour = str_contains(
                        haystack: KeyboardLayout::NEIGHBOURING_LETTERS[$letter],
                        needle: $first,
                    );
                    $this->keepFound(
                        word: $letter . $typed,
                        end: $end,
                        slipKind: $isNeighbour
                            ? SlipKind::NEIGHBOURING_KEY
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
     * The letters a to z that, put before the string the reversed record
     * at `$at` in `$records` spells backwards, make a word.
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

    /** Keeps a word found by its spelling, priced from what the words file says of it. */
    private function keepFound(string $word, int $end, SlipKind $slipKind): void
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
     * Follows the typed letters from `$next` on, from the forward record
     * at `$at` in `$records` (at `$node` in the file), which spells
     * `$key`, after a slip of `$slipKind` where the word had `$slipAt`
     * letters; keeps each word reached that is long enough and cheaper
     * than any found before for its stretch. Where a walk from one node and
     * letter goes is the same for every start that reaches it (a letter
     * replaced at the first letter of one start is a letter left out at
     * the first letter of the next), so it is followed once.
     */
    public function follow(
        string $records,
        int $at,
        int $node,
        string $key,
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
     * The words of at least five letters reached by following the typed
     * letters from `$next` on, from the forward record at `$at` in
     * `$records`, which spells `$key`: each as where it ends, its record
     * and the word.
     *
     * @return list<array{int, string, int, string}>
     */
    private function wordsReached(
        string $records,
        int $at,
        string $key,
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

    /** Keeps the word whose forward record is at `$at` in `$records`, when it is the cheapest for its stretch. */
    private function keep(
        string $records,
        int $at,
        string $key,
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
     * Keeps `$word`, found where `$end` is the first character after it,
     * when it is the cheapest word for its stretch; the slip, the word's
     * flags, cost and capital shares are what price it.
     */
    private function keepWord(
        string $word,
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
        // A doubled first or last letter left out was measured on one pair at most (once at -2.62 bits), so it is priced as another letter left out there.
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
