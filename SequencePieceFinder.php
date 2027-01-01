<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function array_key_last;
use function array_keys;
use function array_map;
use function array_slice;
use function array_unique;
use function array_values;
use function count;
use function implode;
use function in_array;
use function ksort;
use function log;
use function max;
use function mb_strtolower;
use function min;
use function pack;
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
 *
 * @internal
 */
final class SequencePieceFinder
{
    /** Longest measured prefix or suffix spelling ("4evermore"). */
    private const int LONGEST_AFFIX = 9;

    /**
     * @param list<string> $characters
     * @param array<int, array<int, CandidatePiece>> $pieces
     */
    public static function wordSequences(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
        array $breaks = [],
    ): void {
        $length = count(value: $characters);
        /** @var array<int, array{int, float}> $kept Where in `$pieces[$end]` the piece over each stretch is, and what it costs, by `$end << 32 | $begin` (positions stay under 128: `StrengthMeasure::LONGEST_MEASURED` cuts the text before the search). */
        $kept = [];
        /** @var array<int, true> $reindex The ends whose list lost a piece. */
        $reindex = [];
        /** @var array<string, true> $seen The phrases made so far, by what anything built on them looks at (see `isNewPhrase()`). */
        $seen = [];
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
                        if (
                            !self::isNewPhrase(
                                seen: $seen,
                                breaks: $breaks,
                                words: [$left, $right],
                                joined: $left->readAs . $right->readAs,
                                separator: $separator,
                                separatorBits: $separatorBits,
                            )
                        ) {
                            continue;
                        }
                        $pair = self::sequence(
                            files: $files,
                            words: [$left, $right],
                            joined: $left->readAs . $right->readAs,
                            separatorBits: $separatorBits,
                        );
                        if ($pair === null) {
                            continue;
                        }
                        self::keepIfCheapest(
                            pieces: $pieces,
                            kept: $kept,
                            reindex: $reindex,
                            breaks: $breaks,
                            piece: $pair,
                        );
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
                    if (
                        !self::isNewPhrase(
                            seen: $seen,
                            breaks: $breaks,
                            words: [...$read, $next],
                            joined: $joined . $next->readAs,
                            separator: $separator,
                            separatorBits: $separatorBits,
                        )
                    ) {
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
                    self::keepIfCheapest(
                        pieces: $pieces,
                        kept: $kept,
                        reindex: $reindex,
                        breaks: $breaks,
                        piece: $piece,
                    );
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
            kept: $kept,
            reindex: $reindex,
            breaks: $breaks,
        );
        foreach (array_keys(array: $reindex) as $end) {
            $list = array_values(array: $pieces[(int)$end]);
            $pieces[(int)$end] = $list;
        }
    }

    /**
     * Whether `$words` make a phrase worth working with: not one that runs over a break, and not one that is the same
     * as an earlier one of the same number of words. Phrases are the same when everything that is worked out from them
     * later is equal (see `isNewPhrase()`): the same stretch, text and separator, the same sums, and so the same bits in
     * every piece built on them, made later than the earlier phrase's, which therefore wins every tie.
     * A phrase that runs over a break is left out before the comparison: so is everything built on it.
     *
     * @param array<string, true> $seen
     * @param list<CandidatePiece> $words
     */
    private static function isNewPhrase(
        #[SensitiveParameter] array &$seen,
        array $breaks,
        #[SensitiveParameter] array $words,
        #[SensitiveParameter] string $joined,
        #[SensitiveParameter] string $separator,
        float $separatorBits,
    ): bool {
        $first = $words[0];
        $end = $words[count(value: $words) - 1]->end;
        if ($breaks !== []) {
            $begins = [];
            foreach ($words as $word) {
                $begins[] = $word->begin;
            }
            if (self::runsOverBreak(begin: $first->begin, end: $end, wordBegins: $begins, breaks: $breaks)) {
                return false;
            }
        }
        $extras = 0.0;
        $wordCapitals = 0.0;
        $lookAlikes = 0;
        $later = [];
        foreach ($words as $index => $word) {
            $extras += $word->bits - $word->rankBits - $word->capitalBits;
            $wordCapitals += $word->capitalBits;
            $lookAlikes += $word->lookAlikes;
            if ($index > 0) {
                $later[$word->capitals->name ?? CapitalPattern::LOWER_CASE->name] = true;
            }
        }
        ksort(array: $later);
        $key =
            count(value: $words)
            . "\0"
            . $first->begin
            . "\0"
            . $end
            . "\0"
            . $joined
            . "\0"
            . $separator
            . "\0"
            . pack('e', $separatorBits)
            . pack('e', $extras)
            . pack('e', $wordCapitals)
            . "\0"
            . ($first->capitals->name ?? CapitalPattern::LOWER_CASE->name)
            . "\0"
            . implode(separator: ',', array: array_keys(array: $later))
            . "\0"
            . $lookAlikes;
        if (isset($seen[$key])) {
            return false;
        }
        $seen[$key] = true;
        return true;
    }

    /**
     * Whether a piece that runs over a break (a capital that starts a word)
     * where none of its words begins is useless: the search never keeps one.
     *
     * @param list<int> $wordBegins Where each word of the piece begins.
     * @param array<int, true> $breaks
     */
    public static function runsOverBreak(
        int $begin,
        int $end,
        array $wordBegins,
        array $breaks,
    ): bool {
        for ($at = $begin + 1; $at < $end; $at++) {
            if (
                isset($breaks[$at])
                && !in_array(needle: $at, haystack: $wordBegins, strict: true)
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a sequence piece over `$begin` to `$end` costing `$bits` is worth
     * making: no piece over that stretch is kept yet, or this one is cheaper.
     * The search takes a piece of the same kind over the same stretch only for
     * its cost (the first one made wins a tie), so a dearer or equal one made
     * later can never be chosen, and nothing is lost by not making it.
     *
     * @param array<int, array{int, float}> $kept
     */
    private static function beatsKept(
        array $kept,
        int $begin,
        int $end,
        float $bits,
    ): bool {
        $held = $kept[($end << 32) | $begin] ?? null;
        return $held === null || $bits < $held[1];
    }

    /**
     * Adds `$piece` to the list of pieces ending where it ends, unless a piece
     * over its stretch is as cheap or cheaper (made earlier, or a break rules
     * it out); one it beats is taken out and this one goes where it is made, so
     * the order of every other piece stays as it was.
     *
     * @param array<int, array<int, CandidatePiece>> $pieces
     * @param array<int, array{int, float}> $kept
     * @param array<int, true> $reindex
     * @param array<int, true> $breaks
     */
    private static function keepIfCheapest(
        #[SensitiveParameter] array &$pieces,
        array &$kept,
        array &$reindex,
        array $breaks,
        #[SensitiveParameter] CandidatePiece $piece,
    ): void {
        if (
            !self::beatsKept(
                kept: $kept,
                begin: $piece->begin,
                end: $piece->end,
                bits: $piece->bits,
            )
            || (
                $breaks !== []
                && self::runsOverBreak(
                    begin: $piece->begin,
                    end: $piece->end,
                    wordBegins: $piece->wordBegins,
                    breaks: $breaks,
                )
            )
        ) {
            return;
        }
        $key = ($piece->end << 32) | $piece->begin;
        if (isset($kept[$key])) {
            unset($pieces[$piece->end][$kept[$key][0]]);
            $reindex[$piece->end] = true;
        }
        $pieces[$piece->end][] = $piece;
        $kept[$key] = [array_key_last(array: $pieces[$piece->end]), $piece->bits];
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
     * @param array<int, array<int, CandidatePiece>> $pieces
     */
    private static function frames(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array $byBegin,
        #[SensitiveParameter] array $phrases,
        #[SensitiveParameter] array &$pieces,
        array &$kept,
        array &$reindex,
        array $breaks,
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
                        $bits =
                            $word->bits
                            + max(0.0, $price)
                            + max(
                                0.0,
                                $separatorBits,
                            )
                            + $frame->capitalBits;
                        if (
                            !self::beatsKept(
                                kept: $kept,
                                begin: $first->begin,
                                end: $last->end,
                                bits: $bits,
                            )
                        ) {
                            continue;
                        }
                        self::keepIfCheapest(
                            pieces: $pieces,
                            kept: $kept,
                            reindex: $reindex,
                            breaks: $breaks,
                            piece: new CandidatePiece(
                                begin: $first->begin,
                                end: $last->end,
                                kind: PieceKind::WORD_SEQUENCE,
                                text: null,
                                bits: $bits,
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
                            ),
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
        #[SensitiveParameter] array $words,
        #[SensitiveParameter] string $joined,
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
                callback: static fn(#[SensitiveParameter] CandidatePiece $word): int => $word->begin,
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
     * @param array<int, array<int, CandidatePiece>> $pieces
     */
    private static function affixes(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array $byBegin,
        #[SensitiveParameter] array &$pieces,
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
        #[SensitiveParameter] CandidatePiece $word,
        #[SensitiveParameter] string $joined,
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
