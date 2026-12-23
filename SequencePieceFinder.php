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
 * Prices common multi-word sequences by observed frequency rather than as
 * independent words: adjacent sequence-vocabulary pairs (joined or separated
 * by one symbol) use their rank in the word-pair file (`WordPairFile`) plus
 * the measured separator cost; repeated identical words (with or without a
 * separator) use the measured repetition cost; words with common prefix or
 * suffix spellings ("4everpink", "bunnyluv") use the measured rank shift.
 * Three- and four-word sequences extending the 500 commonest pairs use their
 * own sequence rank. Title-cased, first-word-capitalized, and all-caps
 * phrases add the measured capitalization habit cost on top of lowercase.
 */
final class SequencePieceFinder
{
    /** Longest measured prefix or suffix spelling ("4evermore"). */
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
        /** @var array<int, list<CandidatePiece>> $byBegin Forward-matched words indexed by start position. */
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
        /** @var list<array{CandidatePiece, string, string, float, list<CandidatePiece>}> $sequences Matched pairs: piece, concatenated words, separator, separator cost, and constituent words. */
        $sequences = [];
        foreach ($byBegin as $lefts) {
            foreach ($lefts as $left) {
                $gap = $left->end;
                // Joined directly or separated by a single symbol.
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
                            // Flat cost for any separator symbol; which symbol is used makes little difference.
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
        // Common pair followed by a third word with the same separator ("i love lillian"), then a triple plus a fourth ("my name is john").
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
     * Matches common phrase frames around a word (e.g., "i love sparrows",
     * "ILoveMyRomeo", "romeo is my love"): a listed phrase or phrase-vocabulary
     * word before or after any word, priced as the word's own cost plus the
     * frame's measured cost (`PatternPriceFile::WORD_LEAD` and `WORD_FOLLOW`),
     * with any separator priced as in a phrase. Unmeasured listed phrases use
     * the median of measured frames (`*phrase`); unmeasured single words are
     * not treated as frames.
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
        /** @var list<array{CandidatePiece, string, string, float, bool}> $frames Candidate frames: piece, text, separator, separator cost, and whether it is a multi-word phrase. */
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
                // Word joined directly to the frame or separated by one symbol (using the phrase's own separator if present).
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
     * Builds a single piece for `$words` (joined as `$joined`) when present in
     * the word-pair file: rank cost, single separator choice, non-capital
     * overhead of the words beyond their rank, and capitalization priced by the
     * measured phrase habit when available (or per word otherwise).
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
        // Fall back to per-word capitalization cost when no phrase habit was measured; never charge more than that.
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
     * Matches a plain word with a common prefix ("4everpink", "luvbunny") or
     * suffix ("bunnyluv", "jamaica4life") for every measured affix spelling.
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
     * Builds a single piece for a word and its affix: uses the pair's rank from
     * the word-pair file (plus any non-rank word overhead) when present, or the
     * word's cost plus the affix's measured rank shift otherwise.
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
