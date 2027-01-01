<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use ZanHosting\ZanEntropy\_enum\SlipKind;
use ZanHosting\ZanEntropy\_enum\WordCostSource;
use function array_map;
use function array_reverse;
use function array_slice;
use function count;
use function implode;
use function in_array;
use function log;
use function max;
use function mb_convert_case;
use function mb_str_split;
use function mb_strlen;
use function mb_strtolower;
use function min;
use function ord;
use function preg_match;
use function round;
use function str_contains;
use function strlen;
use function strtolower;
use function usort;
use const MB_CASE_FOLD_SIMPLE;

/**
 * The pieces of a string that are words or names: listed words read
 * forwards or backwards, with capitals and look-alikes, words one slip
 * away from a listed word, and the words the caller named.
 *
 * @internal
 */
final class WordPieceFinder
{
    /** A word read backwards costs this much more than the word. */
    public const float REVERSED_BITS = 2.0;

    /** The readings of a run kept at each length, those with the fewest look-alikes first. */
    private const int READINGS_KEPT = 6;
    /** Every letter, as a reading of a symbol that stands for one. */
    private const array LETTERS = [
        ['a', false],
        ['b', false],
        ['c', false],
        ['d', false],
        ['e', false],
        ['f', false],
        ['g', false],
        ['h', false],
        ['i', false],
        ['j', false],
        ['k', false],
        ['l', false],
        ['m', false],
        ['n', false],
        ['o', false],
        ['p', false],
        ['q', false],
        ['r', false],
        ['s', false],
        ['t', false],
        ['u', false],
        ['v', false],
        ['w', false],
        ['x', false],
        ['y', false],
        ['z', false],
    ];

    /** Whether `$character` may stand for a letter: a symbol or emoji, and not a letter, digit or look-alike. */
    private static function isStandIn(#[SensitiveParameter] string $character): bool
    {
        $class = CharacterClass::of(character: $character);
        return (
            (
                $class === CharacterClass::SYMBOL
                || (
                    $class === CharacterClass::OTHER
                    && preg_match(
                        pattern: '/^[\p{L}\p{N}\s]/u',
                        subject: $character,
                    ) !== 1
                )
            )
                && !isset(LookAlikes::LETTERS_FOR[$character])
        );
    }

    /**
     * Every listed word or name that a run starting anywhere spells, read
     * forwards or backwards, each character as itself or, when it is a
     * look-alike, as the letters it stands for. Each is priced by its own
     * cost, its capitals and its look-alikes; a word read backwards costs
     * two bits more. A symbol or emoji that is no look-alike may stand for
     * one letter inside a word ("p😀ssword"), at the measured price of that
     * habit, counted with the look-alikes.
     * What is found from each start depends only on the characters a
     * word can reach from it, so `$found` keeps it for the other strings
     * of the same measuring (the string with its look-alikes read back,
     * the blocks it repeats).
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces The pieces found so far, by where they end.
     * @param array<string, list<CandidatePiece>> $found The words found from each start in this measuring, by the start and the characters after it.
     */
    public static function listedWords(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
        #[SensitiveParameter] array &$found,
    ): void {
        $words = $files->words;
        $length = count(value: $characters);
        $longest = $words->longestWord;
        $standInBits = $files->patternPrices->bits(
            key: PatternPriceFile::SYMBOL_FOR_LETTER,
        );
        for ($begin = 0; $begin < $length; $begin++) {
            $reach =
                $begin
                . "\0"
                . implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin,
                        length: $longest,
                    ),
                );
            if (isset($found[$reach])) {
                foreach ($found[$reach] as $piece) {
                    $pieces[$piece->end][] = $piece;
                }
                continue;
            }
            $fromHere = [];
            // A reading: [key so far, look-alikes read back, record of the key, where a symbol stands for a letter or -1].
            $readings = [['', 0, null, -1]];
            for ($at = $begin; $at < min($length, $begin + $longest); $at++) {
                $character = $characters[$at];
                $options = [];
                $class = CharacterClass::of(character: $character);
                if (
                    $class === CharacterClass::LOWER_CASE
                    || $class === CharacterClass::CAPITAL
                ) {
                    $options[] = [strtolower(string: $character), false];
                } elseif (
                    $class === CharacterClass::OTHER
                    && !self::isStandIn(character: $character)
                ) {
                    $options[] = [mb_strtolower(string: $character), false];
                }
                foreach (LookAlikes::LETTERS_FOR[$character] ?? [] as $letter) {
                    $options[] = [$letter, true];
                }
                // A symbol or emoji that is no look-alike may stand for any letter inside a word ("p😀ssword"), once.
                $standsForLetter =
                    $options === []
                    && $at > $begin
                    && $standInBits !== null
                    && self::isStandIn(character: $character);
                if ($options === [] && !$standsForLetter) {
                    break;
                }
                $next = [];
                foreach ($readings as [$key, $readBack, , $standIn]) {
                    if ($standsForLetter && $standIn !== -1) {
                        continue;
                    }
                    foreach ($standsForLetter ? self::LETTERS : $options as [$letter, $isLookAlike]) {
                        $longer = $key . $letter;
                        $record = $words->wordRecord(key: $longer);
                        $startsAWord =
                            $record !== null
                            && (
                                $record[0]
                                & (
                                    WordAndNameTrie::IS_PREFIX
                                    | WordAndNameTrie::PREFIX_OF_REVERSED_WORD
                                )
                            )
                                !== 0;
                        if ($startsAWord) {
                            $next[] = [
                                $longer,
                                $readBack + ($isLookAlike ? 1 : 0),
                                $record,
                                $standsForLetter ? $at : $standIn,
                            ];
                        }
                    }
                }
                if ($next === []) {
                    break;
                }
                usort(
                    array: $next,
                    callback: static fn(
                        #[SensitiveParameter] array $left,
                        #[SensitiveParameter] array $right,
                    ): int => (
                        $left[1] + ($left[3] === -1 ? 0 : 1)
                        <=> $right[1] + ($right[3] === -1 ? 0 : 1)
                    ),
                );
                $readings = array_slice(
                    array: $next,
                    offset: 0,
                    length: self::READINGS_KEPT,
                );
                foreach ($readings as [$key, $readBack, $record, $standIn]) {
                    $isWord =
                        (
                            $record[0]
                            & (
                                WordAndNameTrie::IS_WORD
                                | WordAndNameTrie::REVERSED_WORD
                            )
                        ) !== 0;
                    // A letter stood for by a symbol is inside the word, never its last.
                    if (!$isWord || $standIn === $at) {
                        continue;
                    }
                    $typed = array_slice(
                        array: $characters,
                        offset: $begin,
                        length: $at - $begin + 1,
                    );
                    [$pattern, $letters, $capitals] =
                        CapitalLetters::pattern(
                            characters: $typed,
                        );
                    $lookAlikeBits =
                        (
                            $readBack > 0
                                ? LookAlikes::price(
                                    typed: $typed,
                                    letters: mb_str_split(string: $key),
                                ) : 0.0
                        )
                        + (
                            $standIn === -1
                                ? 0.0
                                : $standInBits
                                ?? 0.0
                        );
                    $readBack += $standIn === -1 ? 0 : 1;
                    $text = implode(separator: '', array: $typed);
                    if ($record[0] & WordAndNameTrie::IS_WORD) {
                        $capitalBits = CapitalLetters::bits(
                            pattern: $pattern,
                            letters: $letters,
                            capitals: $capitals,
                            capitalFirstShare: $record[4],
                            allCapitalsShare: $record[5],
                        );
                        $fromHere[] = new CandidatePiece(
                            begin: $begin,
                            end: $at + 1,
                            kind: $record[0]
                            & WordAndNameTrie::IS_NAME_ONLY
                                ? PieceKind::NAME
                                : PieceKind::WORD,
                            text: $text,
                            bits: $record[1]
                                + $capitalBits
                                + $lookAlikeBits,
                            readAs: $key,
                            rank: (int)round(
                                num: 2 ** $record[1],
                            ),
                            rankBits: $record[1],
                            costSource: $record[0]
                            & WordAndNameTrie::COST_FROM_BOOKS
                                ? WordCostSource::BOOKS_OR_CENSUS
                                : WordCostSource::PASSWORD_USE,
                            capitals: $pattern,
                            capitalBits: round(num: $capitalBits, precision: 2),
                            lookAlikes: $readBack,
                            lookAlikeBits: round(
                                num: $lookAlikeBits,
                                precision: 2,
                            ),
                            inSequenceVocabulary: (
                                $record[0]
                                & WordAndNameTrie::IN_SEQUENCE_VOCABULARY
                            )
                                !== 0,
                        );
                    }
                    if (
                        $record[0] & WordAndNameTrie::REVERSED_WORD
                        && mb_strlen(string: $key) >= 3
                    ) {
                        $capitalBits = CapitalLetters::bits(
                            pattern: $pattern,
                            letters: $letters,
                            capitals: $capitals,
                        );
                        $fromHere[] = new CandidatePiece(
                            begin: $begin,
                            end: $at + 1,
                            kind: $record[0]
                            & WordAndNameTrie::REVERSED_NAME_ONLY
                                ? PieceKind::NAME
                                : PieceKind::WORD,
                            text: $text,
                            bits: $record[2]
                                + $capitalBits
                                + $lookAlikeBits
                                + self::REVERSED_BITS,
                            readAs: implode(
                                separator: '',
                                array: array_reverse(
                                    array: mb_str_split(string: $key),
                                ),
                            ),
                            rank: (int)round(num: 2 ** $record[2]),
                            rankBits: $record[2],
                            capitals: $pattern,
                            capitalBits: round(num: $capitalBits, precision: 2),
                            lookAlikes: $readBack,
                            lookAlikeBits: round(
                                num: $lookAlikeBits,
                                precision: 2,
                            ),
                            reversed: true,
                        );
                    }
                }
            }
            $found[$reach] = $fromHere;
            foreach ($fromHere as $piece) {
                $pieces[$piece->end][] = $piece;
            }
        }
    }

    /**
     * Words one slip away from a listed word: a letter left out, typed
     * twice, put in, replaced (by the key next to it or by another), or two
     * neighbors swapped. The run typed is all letters, the word has at
     * least five letters and at least four were typed. A piece costs the
     * word, its capitals and the measured price of that kind of slip at
     * that place. Only forwards and without look-alikes.
     * From each start the walk follows the typed letters through the
     * words. At each letter it also tries every slip there once, and a
     * walk that has slipped follows only the typed letters after it
     * (SlipWalk). Of the words found for the same stretch only the
     * cheapest is kept, since the cheapest path can use no other.
     * What is found from each start depends only on the run of letters
     * from it, so `$found` keeps it for the other strings of the same
     * measuring.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     * @param array<string, array<int, CandidatePiece>> $found The words found from each start in this measuring, by the start and its run of letters.
     */
    public static function slippedWords(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
        #[SensitiveParameter] array &$found,
    ): void {
        $words = $files->words;
        $length = count(value: $characters);
        /** @var array<int, ?string> $lowered Each character in lower case when it is a letter, else null. */
        $lowered = [];
        foreach ($characters as $index => $character) {
            $class = CharacterClass::of(character: $character);
            $lowered[$index] =
                $class === CharacterClass::LOWER_CASE
                || $class === CharacterClass::CAPITAL
                    ? strtolower(
                        string: $character,
                    )
                    : null;
        }
        $longest = $words->longestWord;
        /** @var array<string, list<array{int, string, int, string}>> $reached */
        $reached = [];
        $suffixes = self::typedSuffixes(
            words: $words,
            lowered: $lowered,
            length: $length,
        );
        for ($begin = 0; $begin < $length; $begin++) {
            if ($lowered[$begin] === null) {
                continue;
            }
            $run = 0;
            while (
                $begin + $run < $length
                && $lowered[$begin + $run] !== null
            ) {
                $run++;
            }
            if ($run < SlipWalk::TYPED_LETTERS) {
                continue;
            }
            // A walk reads the letters of the run, at most a word and two letters of it.
            $reach =
                $begin
                . "\0"
                . implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin,
                        length: min($run, $longest + 2),
                    ),
                );
            if (isset($found[$reach])) {
                foreach ($found[$reach] as $end => $piece) {
                    $pieces[$end][] = $piece;
                }
                continue;
            }
            $walk = new SlipWalk(
                files: $files,
                characters: $characters,
                lowered: $lowered,
                begin: $begin,
                longestWord: $longest,
                reached: $reached,
            );
            [$records, $at] = $words->forwardRoot();
            $recordsStart = 0;
            $key = '';
            $next = $begin;
            while (strlen(string: $key) < $longest) {
                $keyLength = strlen(string: $key);
                $typed = $lowered[$next] ?? null;
                $following = $lowered[$next + 1] ?? null;
                if ($keyLength === 0) {
                    // At the word's first letter the slips are found from the words read backwards.
                    $walk->firstLetterSlips(suffixes: $suffixes);
                }
                // A letter typed that the word does not have: put in, or typed twice.
                if ($typed !== null && $keyLength > 0) {
                    $isDouble =
                        $typed === $lowered[$next - 1]
                        || $typed === $following;
                    $walk->follow(
                        records: $records,
                        at: $at,
                        node: $recordsStart + $at,
                        key: $key,
                        next: $next + 1,
                        slipKind: $isDouble
                            ? SlipKind::LETTER_TYPED_TWICE
                            : SlipKind::LETTER_PUT_IN,
                        slipAt: $keyLength,
                    );
                }
                $children = ord(
                    character: $records[$at
                        + WordAndNameTrie::FORWARD_CHILD_COUNT],
                );
                $block = $words->forwardChildren(records: $records, at: $at);
                $blockStart = $children === 0
                    ? 0
                    : WordAndNameTrie::forwardChildrenStart(
                        records: $records,
                        at: $at,
                    );
                $typedLetter = $typed === null
                    ? -1
                    : ord(character: $typed)
                    - 97;
                $followingLetter = $following === null
                    ? -1
                    : ord(
                        character: $following,
                    ) - 97;
                // Where in a record the letter mask's byte for each of the two letters is.
                $typedMaskByte =
                    WordAndNameTrie::FORWARD_LETTER_MASK
                        + 3
                    - ($typedLetter >> 3);
                $followingMaskByte =
                    WordAndNameTrie::FORWARD_LETTER_MASK
                        + 3
                    - ($followingLetter >> 3);
                // A word of a letter more that is long enough, reached with this many letters typed, may be kept at once.
                $mayKeepLeftOut =
                    $keyLength + 1 >= SlipWalk::WORD_LETTERS
                    && $next - $begin >= SlipWalk::TYPED_LETTERS;
                $mayKeepReplaced =
                    $keyLength + 1 >= SlipWalk::WORD_LETTERS
                    && $next + 1 - $begin >= SlipWalk::TYPED_LETTERS;
                $mayGoOn = $keyLength + 1 < $longest;
                for ($child = 0; $keyLength > 0 && $child < $children; $child++) {
                    $wordLetter = $block[$child];
                    $code = ord(character: $wordLetter);
                    if ($code < 97 || $code > 122) {
                        continue;
                    }
                    $childAt =
                        $children
                        + (
                            $child
                            * WordAndNameTrie::FORWARD_RECORD_BYTES
                        );
                    $isWord =
                        (
                            ord(character: $block[$childAt])
                            & WordAndNameTrie::IS_WORD
                        ) !== 0;
                    // The word's letter left out: one of a doubled letter, or another. The walk goes on from the letter typed.
                    $leftOutLeadsOn =
                        ($mayKeepLeftOut && $isWord)
                        || (
                            $mayGoOn
                            && $typedLetter >= 0
                            && (
                                (
                                    ord(
                                        character: $block[$childAt
                                            + $typedMaskByte],
                                    ) >> ($typedLetter & 7)
                                ) & 1
                            ) === 1
                        );
                    if ($leftOutLeadsOn) {
                        $isDoubled =
                            $key[$keyLength - 1] === $wordLetter
                            || $wordLetter === $typed;
                        $walk->follow(
                            records: $block,
                            at: $childAt,
                            node: $blockStart + $childAt,
                            key: $key . $wordLetter,
                            next: $next,
                            slipKind: $isDoubled
                                ? SlipKind::DOUBLED_LETTER_LEFT_OUT
                                : SlipKind::LETTER_LEFT_OUT,
                            slipAt: $keyLength,
                        );
                    }
                    // Replaced by the letter typed. The walk goes on from the letter after it.
                    $replacedLeadsOn =
                        ($mayKeepReplaced && $isWord)
                        || (
                            $mayGoOn
                            && $followingLetter >= 0
                            && (
                                (
                                    ord(
                                        character: $block[$childAt
                                            + $followingMaskByte],
                                    ) >> ($followingLetter & 7)
                                ) & 1
                            ) === 1
                        );
                    if (
                        $typed !== null
                        && $wordLetter !== $typed
                        && $replacedLeadsOn
                    ) {
                        $isNeighbor = str_contains(
                            haystack: KeyboardLayout::NEIGHBORING_LETTERS[$wordLetter],
                            needle: $typed,
                        );
                        $walk->follow(
                            records: $block,
                            at: $childAt,
                            node: $blockStart + $childAt,
                            key: $key . $wordLetter,
                            next: $next + 1,
                            slipKind: $isNeighbor
                                ? SlipKind::NEIGHBORING_KEY
                                : SlipKind::OTHER_LETTER,
                            slipAt: $keyLength,
                        );
                    }
                }
                // Two neighbors swapped.
                $mayBeSwapped =
                    $typed !== null
                    && $following !== null
                    && $following !== $typed
                    && WordAndNameTrie::forwardHasLetter(
                        records: $records,
                        at: $at,
                        letter: ord(character: $following) - 97,
                    );
                if ($mayBeSwapped) {
                    $followingAt = WordAndNameTrie::childRecordAt(
                        block: $block,
                        children: $children,
                        byte: $following,
                        recordBytes: WordAndNameTrie::FORWARD_RECORD_BYTES,
                    );
                    if (WordAndNameTrie::forwardHasLetter(
                        records: $block,
                        at: $followingAt,
                        letter: ord(character: $typed) - 97,
                    )) {
                        $swappedBlock = $words->forwardChildren(
                            records: $block,
                            at: $followingAt,
                        );
                        $swappedChildren = ord(
                            character: $block[$followingAt
                                + WordAndNameTrie::FORWARD_CHILD_COUNT],
                        );
                        $swappedAt = WordAndNameTrie::childRecordAt(
                            block: $swappedBlock,
                            children: $swappedChildren,
                            byte: $typed,
                            recordBytes: WordAndNameTrie::FORWARD_RECORD_BYTES,
                        );
                        $swappedStart = WordAndNameTrie::forwardChildrenStart(
                            records: $block,
                            at: $followingAt,
                        );
                        $walk->follow(
                            records: $swappedBlock,
                            at: $swappedAt,
                            node: $swappedStart + $swappedAt,
                            key: $key . $following . $typed,
                            next: $next + 2,
                            slipKind: SlipKind::LETTERS_SWAPPED,
                            slipAt: $keyLength,
                        );
                    }
                }
                if (
                    $typed === null
                    || !WordAndNameTrie::forwardHasLetter(
                        records: $records,
                        at: $at,
                        letter: ord(character: $typed) - 97,
                    )
                ) {
                    break;
                }
                $at = WordAndNameTrie::childRecordAt(
                    block: $block,
                    children: $children,
                    byte: $typed,
                    recordBytes: WordAndNameTrie::FORWARD_RECORD_BYTES,
                );
                $records = $block;
                $recordsStart = $blockStart;
                $key .= $typed;
                $next++;
            }
            $found[$reach] = $walk->cheapest;
            foreach ($walk->cheapest as $end => $piece) {
                $pieces[$end][] = $piece;
            }
        }
    }

    /**
     * For each place in the string and each end after it, the reversed
     * trie's record of the letters typed between, read backwards from the
     * end, where some word ends with them.
     *
     * @param array<int, ?string> $lowered
     *
     * @return array<int, array<int, array{string, int}>>
     */
    private static function typedSuffixes(
        WordAndNameTrie $words,
        #[SensitiveParameter] array $lowered,
        int $length,
    ): array {
        $suffixes = [];
        for ($end = 1; $end <= $length; $end++) {
            [$records, $at] = $words->reversedRoot();
            for ($begin = $end - 1; $begin >= 0 && $end - $begin <= $words->longestWord; $begin--) {
                $letter = $lowered[$begin];
                if ($letter === null) {
                    break;
                }
                $code = ord(character: $letter) - 97;
                $hasLetter =
                    (
                        ord(
                            character: $records[$at
                            + WordAndNameTrie::REVERSED_LETTER_MASK
                            + 3
                                - ($code >> 3)],
                        ) >> ($code & 7)
                    ) & 1;
                if ($hasLetter === 0) {
                    break;
                }
                $children = ord(
                    character: $records[$at
                        + WordAndNameTrie::REVERSED_CHILD_COUNT],
                );
                $records = $words->reversedChildren(records: $records, at: $at);
                $at = WordAndNameTrie::childRecordAt(
                    block: $records,
                    children: $children,
                    byte: $letter,
                    recordBytes: WordAndNameTrie::REVERSED_RECORD_BYTES,
                );
                $suffixes[$begin][$end] = [$records, $at];
            }
        }
        return $suffixes;
    }

    /**
     * The words the caller named (the site's name, the person's name and
     * address), wherever they are typed, with capitals and look-alikes.
     * Each costs log2 of how many there are, as an attacker who tries them
     * first would pay.
     *
     * @param list<string> $characters
     * @param list<string> $contextWords In lower case, each at least three characters.
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function contextWords(
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array $contextWords,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $length = count(value: $characters);
        $choiceBits = log(num: max(1, count(value: $contextWords)), base: 2);
        $comparable = self::comparable(characters: $characters);
        foreach ($contextWords as $word) {
            // Split as the typed text is, so a letter and the marks on it are one character in both.
            $wordCharacters = self::comparable(
                characters: Characters::firstOf(
                    text: $word,
                    most: StrengthMeasure::LONGEST_MEASURED,
                ),
            );
            $wordLength = count(value: $wordCharacters);
            for ($begin = 0; $begin + $wordLength <= $length; $begin++) {
                $typed = array_slice(
                    array: $characters,
                    offset: $begin,
                    length: $wordLength,
                );
                foreach ($typed as $index => $character) {
                    $matches =
                        $comparable[$begin + $index]
                            === $wordCharacters[$index]
                        || in_array(
                            needle: $wordCharacters[$index],
                            haystack: LookAlikes::LETTERS_FOR[$character] ?? [],
                            strict: true,
                        );
                    if (!$matches) {
                        continue 2;
                    }
                }
                [$pattern, $letters, $capitals] =
                    CapitalLetters::pattern(
                        characters: $typed,
                    );
                [, $readBack, $lookAlikeBits] =
                    LookAlikes::undoneInLowerCase(
                        characters: $typed,
                    );
                $pieces[$begin + $wordLength][] = new CandidatePiece(
                    begin: $begin,
                    end: $begin + $wordLength,
                    kind: PieceKind::CONTEXT_WORD,
                    text: implode(separator: '', array: $typed),
                    bits: $choiceBits
                        + CapitalLetters::bits(
                            pattern: $pattern,
                            letters: $letters,
                            capitals: $capitals,
                        )
                        + $lookAlikeBits,
                    readAs: $word,
                    capitals: $pattern,
                    lookAlikes: $readBack,
                );
            }
        }
    }

    /**
     * Each character as a caller's word is compared: whichever case it has,
     * and a Latin letter without its accent, which can be written as one
     * character or as a letter and a mark.
     *
     * @param list<string> $characters
     *
     * @return list<string>
     */
    private static function comparable(#[SensitiveParameter] array $characters): array
    {
        [$plain] = UnicodeFolding::fold(characters: $characters);
        return array_map(
            callback: static fn(string $character): string => mb_convert_case(
                string: mb_strtolower(string: $character),
                mode: MB_CASE_FOLD_SIMPLE,
            ),
            array: $plain,
        );
    }
}
