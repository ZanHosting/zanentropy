<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function array_map;
use function array_slice;
use function array_unique;
use function count;
use function implode;
use function log;
use function max;
use function mb_strtolower;
use function min;
use function round;

/**
 * Words people put together, priced by how often they really are put
 * together rather than as words chosen apart: two words of the sequence
 * vocabulary next to each other, joined or with one separator between,
 * priced by the pair's own rank among the leaked passwords (WordPairFile)
 * and the measured price of a separator in a phrase; the same word typed
 * twice, with nothing or a separator between, priced by the measured price
 * of that habit; and a word with a spelling people put before or after
 * words ("4everpink", "bunnyluv"), priced by how far down the leaked list
 * that spelling moves a word. A common pair with a third word after it is
 * priced by the three words' own rank, which the word-pair file holds for
 * the 500 commonest pairs, and a common three with a fourth the same way.
 * A phrase whose words all have a capital first, whose first word alone
 * has one, or which is all in capitals is priced by the measured price of
 * that habit over the phrase in lower case.
 */
final class SequencePieceFinder
{
    /** The longest spelling measured before or after a word ("4evermore"). */
    private const int LONGEST_AFFIX = 9;

    /**
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function wordSequences(
        OpenDataFiles $files,
        array $characters,
        array &$pieces,
    ): void {
        $length = count(value: $characters);
        /** @var array<int, list<CandidatePiece>> $byBegin The words read forwards, by where they begin. */
        $byBegin = [];
        foreach ($pieces as $endingHere) {
            foreach ($endingHere as $piece) {
                $isPlainWord =
                    (
                        $piece->kind === PieceKind::WORD
                        || $piece->kind === PieceKind::NAME
                    )
                    && !$piece->reversed
                    && $piece->slip === null
                    && $piece->readAs !== null;
                if ($isPlainWord) {
                    $byBegin[$piece->begin][] = $piece;
                }
            }
        }
        $prices = $files->patternPrices;
        self::affixes(
            files: $files,
            characters: $characters,
            byBegin: $byBegin,
            pieces: $pieces,
        );
        /** @var list<array{CandidatePiece, string, string, float, list<CandidatePiece>}> $sequences Each pair found: its piece, its words joined, its separator, what its separator costs, and its words. */
        $sequences = [];
        foreach ($byBegin as $lefts) {
            foreach ($lefts as $left) {
                $gap = $left->end;
                // Joined, or with one symbol between.
                $joins = [[$gap, '']];
                if (
                    $gap < $length
                    && CharacterClass::of(
                        character: $characters[$gap],
                    ) === CharacterClass::SYMBOL
                ) {
                    $joins[] = [$gap + 1, $characters[$gap]];
                }
                foreach ($joins as [$rightBegin, $separator]) {
                    foreach ($byBegin[$rightBegin] ?? [] as $right) {
                        if ($left->readAs === $right->readAs) {
                            // One price for any symbol between: which symbol it is says little.
                            $twice = $prices->bits(
                                key: PatternPriceFile::WORD_TWICE
                                    . (
                                        $separator
                                        === ''
                                            ? 'none'
                                            : 'any-symbol'
                                    ),
                            );
                            if ($twice !== null) {
                                $pieces[$right->end][] = new CandidatePiece(
                                    begin: $left->begin,
                                    end: $right->end,
                                    kind: PieceKind::REPEAT,
                                    text: null,
                                    bits: $left->bits
                                        + max(0.0, $twice)
                                        + ($right->bits - $right->rankBits),
                                    repeatedBlock: $left->readAs,
                                    repeatTimes: 2,
                                );
                            }
                        }
                        if (
                            !$left->inSequenceVocabulary
                            || !$right->inSequenceVocabulary
                        ) {
                            continue;
                        }
                        $separatorBits = $separator === ''
                            ? 0.0
                            : $prices->bits(
                                key: PatternPriceFile::PHRASE_SEPARATOR
                                    . $separator,
                            );
                        if ($separatorBits === null) {
                            continue;
                        }
                        $separatorBits = max(0.0, $separatorBits);
                        $pair = self::sequence(
                            files: $files,
                            words: [$left, $right],
                            joined: $left->readAs . $right->readAs,
                            separatorBits: $separatorBits,
                        );
                        if ($pair === null) {
                            continue;
                        }
                        $pieces[$pair->end][] = $pair;
                        $sequences[] = [
                            $pair,
                            $left->readAs . $right->readAs,
                            $separator,
                            $separatorBits,
                            [$left, $right],
                        ];
                    }
                }
            }
        }
        $phrases = $sequences;
        // A common pair and a third word after it with the same separator ("i love lillian"), then a common three and a fourth ("my name is john").
        for ($words = 3; $words <= 4; $words++) {
            $longer = [];
            foreach ($sequences as [$sequence, $joined, $separator, $separatorBits, $read]) {
                $nextBegin = $sequence->end + ($separator === '' ? 0 : 1);
                if (
                    $separator !== ''
                    && ($characters[$sequence->end] ?? null) !== $separator
                ) {
                    continue;
                }
                foreach ($byBegin[$nextBegin] ?? [] as $next) {
                    if (!$next->inSequenceVocabulary) {
                        continue;
                    }
                    $piece = self::sequence(
                        files: $files,
                        words: [...$read, $next],
                        joined: $joined . $next->readAs,
                        separatorBits: $separatorBits,
                    );
                    if ($piece === null) {
                        continue;
                    }
                    $pieces[$piece->end][] = $piece;
                    $longer[] = [
                        $piece,
                        $joined . $next->readAs,
                        $separator,
                        $separatorBits,
                        [...$read, $next],
                    ];
                }
            }
            $sequences = $longer;
            $phrases = [...$phrases, ...$longer];
        }
        self::frames(
            files: $files,
            characters: $characters,
            byBegin: $byBegin,
            phrases: $phrases,
            pieces: $pieces,
        );
    }

    /**
     * A frame people put words into, and the word in it ("i love sparrows",
     * "ILoveMyRomeo", "romeo is my love"): a listed phrase or a word of the
     * phrase vocabulary, then or after any word, priced as the word's own
     * cost and the frame's measured price (PatternPriceFile::WORD_LEAD and
     * WORD_FOLLOW), with a separator between them priced as in a phrase. A
     * listed phrase that was not measured as a frame takes the median of
     * those that were (`*phrase`); a word that was not is no frame.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $byBegin
     * @param list<array{CandidatePiece, string, string, float, list<CandidatePiece>}> $phrases
     * @param array<int, list<CandidatePiece>> $pieces
     */
    private static function frames(
        OpenDataFiles $files,
        array $characters,
        array $byBegin,
        array $phrases,
        array &$pieces,
    ): void {
        $prices = $files->patternPrices;
        $length = count(value: $characters);
        /** @var list<array{CandidatePiece, string, string, float, bool}> $frames Each frame: its piece, its text, its separator and what that costs, and whether it is a phrase. */
        $frames = [];
        /** @var array<int, list<CandidatePiece>> $byEnd */
        $byEnd = [];
        foreach ($byBegin as $words) {
            foreach ($words as $word) {
                $byEnd[$word->end][] = $word;
                if ($word->inSequenceVocabulary) {
                    $frames[] = [$word, $word->readAs ?? '', '', 0.0, false];
                }
            }
        }
        foreach ($phrases as [$phrase, $joined, $separator, $separatorBits]) {
            $frames[] = [$phrase, $joined, $separator, $separatorBits, true];
        }
        foreach ($frames as [$frame, $text, $frameSeparator, $frameSeparatorBits, $isPhrase]) {
            foreach ([
                [PatternPriceFile::WORD_LEAD, $frame->end, 1],
                [PatternPriceFile::WORD_FOLLOW, $frame->begin, -1],
            ] as [$side, $edge, $direction]) {
                $price =
                    $prices->bits(key: $side . $text)
                    ?? (
                        $isPhrase
                            ? $prices->bits(key: $side . '*phrase')
                            : null
                    );
                if ($price === null) {
                    continue;
                }
                // The word joined to the frame, or one symbol away, the phrase's own separator if it has one.
                $gaps = [[0, '']];
                $between = $direction === 1 ? $edge : $edge - 1;
                if (
                    $between >= 0
                    && $between < $length
                    && CharacterClass::of(character: $characters[$between])
                        === CharacterClass::SYMBOL
                    && (
                        $frameSeparator === ''
                        || $frameSeparator === $characters[$between]
                    )
                ) {
                    $gaps[] = [1, $characters[$between]];
                }
                foreach ($gaps as [$gap, $separator]) {
                    $separatorBits = $frameSeparatorBits;
                    if ($separator !== '' && $frameSeparator === '') {
                        $separatorBits = $prices->bits(
                            key: PatternPriceFile::PHRASE_SEPARATOR
                                . $separator,
                        );
                        if ($separatorBits === null) {
                            continue;
                        }
                    }
                    $candidates = $direction === 1
                        ? $byBegin[$edge + $gap]
                        ?? []
                        : $byEnd[$edge - $gap] ?? [];
                    foreach ($candidates as $word) {
                        if ($word->readAs === $frame->readAs) {
                            continue;
                        }
                        $first = $direction === 1 ? $frame : $word;
                        $last = $direction === 1 ? $word : $frame;
                        $pieces[$last->end][] = new CandidatePiece(
                            begin: $first->begin,
                            end: $last->end,
                            kind: PieceKind::WORD_SEQUENCE,
                            text: null,
                            bits: $word->bits
                                + max(0.0, $price)
                                + max(
                                    0.0,
                                    $separatorBits,
                                )
                                + $frame->capitalBits,
                            capitals: $first->capitals,
                            capitalBits: $frame->capitalBits
                                + $word->capitalBits,
                            lookAlikes: $word->lookAlikes,
                            words: max(1, $frame->words) + 1,
                            wordBegins: [
                                ...(
                                    $frame->wordBegins === []
                                        ? [$frame->begin]
                                        : $frame->wordBegins
                                ),
                                $word->begin,
                            ],
                        );
                    }
                }
            }
        }
    }

    /**
     * The words `$words`, read as `$joined`, as one piece when the
     * word-pair file holds them: their rank, the separator chosen once,
     * what the words cost beyond their rank apart from capitals, and the
     * capitals priced as the phrase's habit where one was measured, or word
     * by word otherwise.
     *
     * @param list<CandidatePiece> $words
     */
    private static function sequence(
        OpenDataFiles $files,
        array $words,
        string $joined,
        float $separatorBits,
    ): ?CandidatePiece {
        $guesses = $files->wordPairs->guesses(password: $joined);
        if ($guesses === null) {
            return null;
        }
        $first = $words[0];
        $last = $words[count(value: $words) - 1];
        $extras = 0.0;
        $wordCapitals = 0.0;
        $lookAlikes = 0;
        $patterns = [];
        foreach ($words as $word) {
            $extras += $word->bits - $word->rankBits - $word->capitalBits;
            $wordCapitals += $word->capitalBits;
            $lookAlikes += $word->lookAlikes;
            $patterns[] = $word->capitals ?? CapitalPattern::LOWER_CASE;
        }
        $rest = array_unique(
            array: array_map(
                callback: static fn(CapitalPattern $pattern): string => $pattern->name,
                array: array_slice(array: $patterns, offset: 1),
            ),
        );
        $habit = match (true) {
            $rest === [CapitalPattern::LOWER_CASE->name]
                && $patterns[0] === CapitalPattern::LOWER_CASE
                => 'none',
            $rest === [CapitalPattern::FIRST_LETTER->name]
                && $patterns[0] === CapitalPattern::FIRST_LETTER
                => 'each-word',
            $rest === [CapitalPattern::LOWER_CASE->name]
                && $patterns[0] === CapitalPattern::FIRST_LETTER
                => 'first-word',
            $rest === [CapitalPattern::ALL_LETTERS->name]
                && $patterns[0] === CapitalPattern::ALL_LETTERS
                => 'all-letters',
            default => null,
        };
        // Word by word where no habit was measured; never more than that.
        $capitalBits = $wordCapitals;
        if ($habit === 'none') {
            $capitalBits = 0.0;
        } elseif ($habit !== null) {
            $habitBits = $files->patternPrices->bits(
                key: PatternPriceFile::SEQUENCE_CAPITALS . $habit,
            );
            if ($habitBits !== null) {
                $capitalBits = min($wordCapitals, max(0.0, $habitBits));
            }
        }
        return new CandidatePiece(
            begin: $first->begin,
            end: $last->end,
            kind: PieceKind::WORD_SEQUENCE,
            text: null,
            bits: log(num: max(1, $guesses), base: 2)
                + $extras
                + $capitalBits
                + $separatorBits,
            capitals: $first->capitals,
            capitalBits: round(num: $capitalBits, precision: 2),
            lookAlikes: $lookAlikes,
            words: count(value: $words),
            wordBegins: array_map(
                callback: static fn(CandidatePiece $word): int => $word->begin,
                array: $words,
            ),
        );
    }

    /**
     * A plain word with a spelling people put before it ("4everpink",
     * "luvbunny") or after it ("bunnyluv", "jamaica4life"), for each
     * spelling measured.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $byBegin
     * @param array<int, list<CandidatePiece>> $pieces
     */
    private static function affixes(
        OpenDataFiles $files,
        array $characters,
        array $byBegin,
        array &$pieces,
    ): void {
        $prices = $files->patternPrices;
        $length = count(value: $characters);
        foreach ($byBegin as $begin => $words) {
            foreach ($words as $word) {
                for ($affixLength = 2; $affixLength <= min(self::LONGEST_AFFIX, $begin); $affixLength++) {
                    $affix = mb_strtolower(
                        string: implode(
                            separator: '',
                            array: array_slice(
                                array: $characters,
                                offset: $begin - $affixLength,
                                length: $affixLength,
                            ),
                        ),
                    );
                    $lead = $prices->bits(
                        key: PatternPriceFile::WORD_LEAD . $affix,
                    );
                    if ($lead !== null) {
                        $pieces[$word->end][] = self::withAffix(
                            files: $files,
                            word: $word,
                            joined: $affix . $word->readAs,
                            begin: $begin - $affixLength,
                            end: $word->end,
                            affixBits: $lead,
                        );
                    }
                }
                for (
                    $affixLength = 2;
                    $affixLength <= min(
                        self::LONGEST_AFFIX,
                        $length - $word->end,
                    );
                    $affixLength++
                ) {
                    $affix = mb_strtolower(
                        string: implode(
                            separator: '',
                            array: array_slice(
                                array: $characters,
                                offset: $word->end,
                                length: $affixLength,
                            ),
                        ),
                    );
                    $follow = $prices->bits(
                        key: PatternPriceFile::WORD_FOLLOW . $affix,
                    );
                    if ($follow !== null) {
                        $pieces[$word->end + $affixLength][] = self::withAffix(
                            files: $files,
                            word: $word,
                            joined: $word->readAs . $affix,
                            begin: $word->begin,
                            end: $word->end + $affixLength,
                            affixBits: $follow,
                        );
                    }
                }
            }
        }
    }

    /**
     * The word and its spelling as one piece: by the pair's own rank when
     * the word-pair file holds it, with what the word costs beyond its
     * rank; otherwise the word as priced and the spelling's measured shift.
     */
    private static function withAffix(
        OpenDataFiles $files,
        CandidatePiece $word,
        string $joined,
        int $begin,
        int $end,
        float $affixBits,
    ): CandidatePiece {
        $guesses = $files->wordPairs->guesses(password: $joined);
        $bits = $word->bits + max(0.0, $affixBits);
        if ($guesses !== null) {
            $bits = min(
                $bits,
                log(num: max(1, $guesses), base: 2)
                    + $word->bits
                    - $word->rankBits,
            );
        }
        return new CandidatePiece(
            begin: $begin,
            end: $end,
            kind: PieceKind::WORD_WITH_AFFIX,
            text: null,
            bits: $bits,
            capitals: $word->capitals,
            capitalBits: $word->capitalBits,
            lookAlikes: $word->lookAlikes,
            words: 2,
        );
    }
}
