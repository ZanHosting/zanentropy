<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\BruteForceAlphabet;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\CharacterModel;
use ZanHosting\ZanEntropy\_enum\PieceCombination;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use ZanHosting\ZanEntropy\_enum\PiecePlace;
use function array_fill;
use function array_filter;
use function array_flip;
use function array_keys;
use function array_slice;
use function array_unshift;
use function array_values;
use function arsort;
use function ceil;
use function count;
use function ctype_digit;
use function implode;
use function intdiv;
use function log;
use function max;
use function min;
use function ord;
use function round;
use function strlen;
use function strpos;
use function strtolower;
use const ARRAY_FILTER_USE_KEY;
use const INF;

/**
 * Finds the lowest-cost attacker description of a user-composed string: the
 * pieces an attacker would assemble it from and the cost of trying them in
 * that order. Each candidate piece is an edge from its start position to its
 * end position; a single pass records, at each position, the cheapest path to
 * reach it while tracking the last remembered separator (reusing a separator
 * is free) and whether the previous piece was a word (consecutive words pay a
 * join cost). Unexplained character runs are edges as well, so the search
 * automatically chooses a single run when it is cheaper than smaller pieces.
 * Partial paths whose cost plus a lower bound for the remainder already exceed
 * a known complete path are pruned, preserving exactness while keeping long
 * strings fast. All cached state belongs to a single string and is discarded
 * afterward.
 *
 * @internal
 */
final class CheapestDescriptionSearch
{
    /** Each piece after the first pays a kind-transition cost. */
    public const float KIND_BITS = 1.0;
    /** Concatenating two words: measured at least 12.88 bits over the product of their ranks, minus the 2.59 split cost already charged. */
    private const float WORD_JOIN_BITS = 10.3;
    /** Cost of selecting one power-of-two word tier, log2(18). */
    private const float TIER_CHOICE_BITS = 4.17;
    /** Separators considered inside the word-tier model: attackers joining words try roughly ten. */
    private const float TIER_SEPARATOR_CHOICES = 10.0;
    /** Discount on capital-first when followed by a measured ending: 5.05 minus the mean of 1.05 (Word!) and 3.30 (Word1). */
    private const float CAPITAL_WITH_ENDING_DISCOUNT = 2.85;
    /** Median measured cost of a 1- to 4-digit trailing number; rarer values are mostly unlisted, so theirs is only a lower bound. */
    private const array DIGITS_MEDIAN_SHIFT = [
        1 => 9.3,
        2 => 10.9,
        3 => 17.4,
        4 => 18.8,
    ];
    /** Median measured cost of a trailing year (1950 to 2025) after a word. */
    private const float YEAR_MEDIAN_SHIFT = 12.3;
    /** Trailing symbols ordered by how often people append them to a word, most common first (measured). */
    private const string SYMBOLS_BY_POPULARITY = "!.@*_-$?#:+,&%'~)/=` \\>(^}];|\"<[{";
    /**
     * Maximum unexplained character-run length priced as a single piece. Every
     * run up to this length is evaluated so the search picks one long run when
     * cheaper than splitting. Longer unexplained stretches are priced as two or
     * more runs, adding a split term and junction for each (at most 18 bits
     * across 19,174 strings, all already above 450 bits); halving the measured
     * length halves the candidate runs in a 128-character string.
     */
    private const int LONGEST_CHARACTER_RUN = 64;
    /** Runs up to this length are materialized as pieces (so they can receive positional pricing); longer runs are stored as numeric costs only. */
    private const int SHORT_RUN = 4;
    private const int LONGEST_REPEATED_BLOCK = 32;
    /** Maximum trailing symbols after a number measured as a single ending ("!@#$"). */
    private const int LONGEST_SYMBOL_TAIL = 4;
    /** Separators tracked by the search: the most common symbols appearing at least twice. */
    private const int MOST_REMEMBERED_SEPARATORS = 4;
    /** Previous piece kind: ordinary, word, measured, or none yet (in tier mode, a word from the tier). */
    private const int AFTER_ORDINARY = 0;
    private const int AFTER_WORD = 1;
    private const int AFTER_MEASURED = 2;
    private const int AT_START = 3;
    private const int AFTER_TIER_WORD = 4;
    private const int LAST_KINDS = 5;

    /** Current recursion depth for nested repeated blocks. */
    private int $depth = 0;

    /** @var array<int, array<int, float>> Cost in bits of m characters from each alphabet for the current string. */
    private array $alphabetBits = [];

    /** @var array<string, float> Cached cost in bits of each repeated block for the current string. */
    private array $blockBits = [];

    /** @var array<string, list<CandidatePiece>> Dictionary words matched from each start position for the current string (`WordPieceFinder::listedWords`). */
    private array $listedWordsFrom = [];

    /** @var array<string, array<int, CandidatePiece>> Single-slip words matched from each start position for the current string (`WordPieceFinder::slippedWords`). */
    private array $slippedWordsFrom = [];

    /** @var array<string, array{list<CandidatePiece>, array<int, float>, array<int, float>, array<int, true>}> Symbol and character runs from each start position for the current string (`symbolAndRunsFrom`). */
    private array $runsFrom = [];

    /** @var array<string, int> Cached character class mask for each character seen in the current string (`CharacterClass::of`). */
    private array $classOf = [];

    /** @var list<BruteForceAlphabet> Alphabets in the order an attacker tries them. */
    private readonly array $alphabets;

    /** @param list<string> $contextWords Lowercase words, each at least three characters long. */
    public function __construct(
        private readonly OpenDataFiles $files,
        #[SensitiveParameter] private readonly array $contextWords,
    ) {
        $this->alphabets = BruteForceAlphabet::cases();
    }

    /**
     * Finds the cheapest description of `$characters`, also trying variants with
     * every look-alike decoded back to its letter (charged once for the whole
     * string). Characters that can represent two letters are tried both ways,
     * consistently across the string.
     *
     * @param list<string> $characters
     *
     * @return array{float, list<CandidatePiece>, PieceCombination}
     */
    public function describe(#[SensitiveParameter] array $characters): array
    {
        [$bits, $pieces, $combination] =
            $this->composed(
                characters: $characters,
            );
        $twoWay = [];
        foreach ($characters as $character) {
            if (count(value: LookAlikes::LETTERS_FOR[$character] ?? []) > 1) {
                $twoWay[$character] = true;
            }
        }
        $choices = [[]];
        foreach (array_slice(
            array: array_keys(array: $twoWay),
            offset: 0,
            length: 2,
        ) as $character) {
            $next = [];
            foreach ($choices as $choice) {
                $next[] = $choice + [$character => 0];
                $next[] = $choice + [$character => 1];
            }
            $choices = $next;
        }
        foreach ($choices as $choice) {
            [$undone, $undoBits, $readBack] = LookAlikes::undoEverywhere(
                characters: $characters,
                choice: $choice,
            );
            if ($readBack === 0 || $undoBits >= $bits) {
                continue;
            }
            [$undoneBits, $undonePieces, $undoneCombination] = $this->composed(
                characters: $undone,
                ceiling: $bits - $undoBits,
            );
            if ($undoneBits + $undoBits < $bits) {
                $bits = $undoneBits + $undoBits;
                $combination = $undoneCombination;
                $pieces = [
                    new CandidatePiece(
                        begin: 0,
                        end: count(value: $characters),
                        kind: PieceKind::LOOK_ALIKES_UNDONE,
                        text: implode(separator: '', array: $undone),
                        bits: $undoBits,
                        lookAlikes: $readBack,
                    ),
                    ...$undonePieces,
                ];
            }
        }
        // Full-width or accented letters folded back to plain ASCII letters.
        [$folded, $fullWidth, $accented] =
            UnicodeFolding::fold(
                characters: $characters,
            );
        if ($fullWidth + $accented > 0) {
            $prices = $this->files->patternPrices;
            $foldBits =
                (
                    $fullWidth > 0
                        ? $prices->bits(
                            key: PatternPriceFile::FULL_WIDTH_LETTERS,
                        ) ?? INF
                        : 0.0
                )
                + (
                    $accented > 0
                        ? $prices->bits(
                            key: PatternPriceFile::ACCENTED_LETTERS,
                        ) ?? INF
                        : 0.0
                );
            if ($foldBits < $bits) {
                [$foldedBits, $foldedPieces, $foldedCombination] = $this->composed(
                    characters: $folded,
                    ceiling: $bits - $foldBits,
                );
                if ($foldedBits + $foldBits < $bits) {
                    $bits = $foldedBits + $foldBits;
                    $combination = $foldedCombination;
                    $pieces = [
                        new CandidatePiece(
                            begin: 0,
                            end: count(value: $characters),
                            kind: PieceKind::LETTERS_FOLDED,
                            text: implode(separator: '', array: $folded),
                            bits: $foldBits,
                        ),
                        ...$foldedPieces,
                    ];
                }
            }
        }
        // CamelCase/PascalCase words ("PoliceSchool"): evaluate lowercase with word breaks at each capital, charging capitalization once.
        $capitalStarts = self::capitalAtEachWord(characters: $characters);
        $habit = $capitalStarts === null
            ? null
            : $this->files->patternPrices->bits(
                key: PatternPriceFile::SEQUENCE_CAPITALS . 'each-word',
            );
        if ($capitalStarts !== null && $habit !== null) {
            $habit = max(0.0, $habit);
            if ($habit < $bits) {
                $lowered = [];
                foreach ($characters as $at => $character) {
                    $lowered[] = isset($capitalStarts[$at])
                        ? strtolower(
                            string: $character,
                        )
                        : $character;
                }
                [$loweredBits, $loweredPieces, $loweredCombination] = $this->composed(
                    characters: $lowered,
                    ceiling: $bits - $habit,
                    breaks: $capitalStarts,
                );
                if ($loweredBits + $habit < $bits) {
                    $bits = $loweredBits + $habit;
                    $combination = $loweredCombination;
                    $pieces = [
                        new CandidatePiece(
                            begin: 0,
                            end: count(value: $characters),
                            kind: PieceKind::CAPITAL_AT_EACH_WORD,
                            text: implode(separator: '', array: $lowered),
                            bits: $habit,
                            capitals: CapitalPattern::FIRST_LETTER,
                            capitalBits: $habit,
                        ),
                        ...$loweredPieces,
                    ];
                }
            }
        }
        return [$bits, $pieces, $combination];
    }

    /**
     * Finds positions where a capital starts each of two or more words (as in
     * `"PoliceSchool"`): an uppercase Latin letter followed by a lowercase
     * letter. Returns null if fewer than two such boundaries exist.
     *
     * @param list<string> $characters
     *
     * @return ?array<int, true>
     */
    private static function capitalAtEachWord(#[SensitiveParameter] array $characters): ?array
    {
        $length = count(value: $characters);
        $starts = [];
        foreach ($characters as $at => $character) {
            if (
                CharacterClass::of(character: $character)
                !== CharacterClass::CAPITAL
            ) {
                continue;
            }
            $before = $at > 0
                ? CharacterClass::of(
                    character: $characters[$at - 1],
                )
                : null;
            $after = $at + 1 < $length
                ? CharacterClass::of(
                    character: $characters[$at + 1],
                )
                : null;
            if (
                $before === CharacterClass::CAPITAL
                || $after !== CharacterClass::LOWER_CASE
            ) {
                return null;
            }
            $starts[$at] = true;
        }
        return count(value: $starts) >= 2 ? $starts : null;
    }

    /**
     * Finds the cheapest composed description of `$characters`. When `$ceiling`
     * is given, paths costing at least `$ceiling` may be pruned—the result is
     * exact below `$ceiling`, and INF or at least `$ceiling` otherwise. The
     * pass without leaked passwords (which selects the tier) always runs in
     * full so `$ceiling` never alters tier selection. When `$breaks` marks
     * positions where a capital was lowercased, only a word may start there
     * and no piece may cross one (except a word sequence starting a word at
     * that index), independently of the leaked-password file so a larger file
     * can only add cheaper readings.
     *
     * @param list<string> $characters
     * @param array<int, true> $breaks
     *
     * @return array{float, list<CandidatePiece>, PieceCombination}
     */
    public function composed(
        #[SensitiveParameter] array $characters,
        float $ceiling = INF,
        array $breaks = [],
    ): array {
        $length = count(value: $characters);
        if ($length === 0) {
            return [0.0, [], PieceCombination::EMPTY];
        }
        $files = $this->files;
        /** @var array<int, list<CandidatePiece>> $found Candidate pieces grouped by end index. */
        $found = array_fill(start_index: 0, count: $length + 1, value: []);
        WordPieceFinder::listedWords(
            files: $files,
            characters: $characters,
            pieces: $found,
            found: $this->listedWordsFrom,
        );
        WordPieceFinder::slippedWords(
            files: $files,
            characters: $characters,
            pieces: $found,
            found: $this->slippedWordsFrom,
        );
        OtherScriptPieceFinder::words(
            files: $files,
            characters: $characters,
            pieces: $found,
        );
        SequencePieceFinder::wordSequences(
            files: $files,
            characters: $characters,
            pieces: $found,
            breaks: $breaks,
        );
        /** @var array<int, list<CandidatePiece>> $found Every list was made a list again at the end of wordSequences(). */
        if ($this->contextWords !== []) {
            WordPieceFinder::contextWords(
                characters: $characters,
                contextWords: $this->contextWords,
                pieces: $found,
            );
        }
        PatternPieceFinder::knownPasswords(
            files: $files,
            characters: $characters,
            pieces: $found,
        );
        PatternPieceFinder::numbersAndDates(
            files: $files,
            characters: $characters,
            pieces: $found,
        );
        PatternPieceFinder::keyboardWalks(
            files: $files,
            characters: $characters,
            pieces: $found,
        );
        PatternPieceFinder::sequences(
            files: $files,
            characters: $characters,
            pieces: $found,
        );
        PatternPieceFinder::counting(characters: $characters, pieces: $found);
        if ($this->depth < 2) {
            $this->repeats(characters: $characters, pieces: $found);
            $this->countedBlocks(characters: $characters, pieces: $found);
        }
        [$runBits, $runSplits, $runWordLike] = $this->symbolsAndRuns(
            characters: $characters,
            pieces: $found,
            breaks: $breaks,
        );
        $this->priceWhereTheyStand(
            pieces: $found,
            length: $length,
            characters: $characters,
        );
        $this->chainedEndings(
            pieces: $found,
            length: $length,
            characters: $characters,
        );
        if ($breaks !== []) {
            $found = self::keptAtBreaks(pieces: $found, breaks: $breaks);
        }
        $hasKnown = false;
        $byBegin = array_fill(start_index: 0, count: $length, value: []);
        foreach ($found as $endingHere) {
            foreach ($endingHere as $piece) {
                $byBegin[$piece->begin][] = $piece;
                $hasKnown =
                    $hasKnown
                    || $piece->kind === PieceKind::KNOWN_PASSWORD;
            }
        }
        $graph = new PieceGraph(
            characters: $characters,
            byEnd: $found,
            byBegin: $byBegin,
            runBits: $runBits,
            runSplits: $runSplits,
            runWordLike: $runWordLike,
            remembered: self::rememberedSeparators(characters: $characters),
        );
        // A single lower bound works for both product searches because including leaked passwords can only lower costs.
        $productLow = $this->lowerBounds(graph: $graph, tier: null);
        // Run without leaked passwords first: this fixes the tier and bounds subsequent searches.
        [$bits, $chosen] = $this->cheapestPath(
            graph: $graph,
            tier: null,
            withKnown: false,
            bound: INF,
            low: $productLow,
        );
        $tier = self::tierOfWords(path: $chosen);
        if ($hasKnown) {
            [$knownBits, $knownPath] = $this->cheapestPath(
                graph: $graph,
                tier: null,
                withKnown: true,
                bound: min($bits, $ceiling),
                low: $productLow,
            );
            if ($knownBits < $bits) {
                $bits = $knownBits;
                $chosen = $knownPath;
            }
        }
        $combination = PieceCombination::PRODUCT;
        if ($tier !== null) {
            [$tierBits, $tierPath] = $this->cheapestPath(
                graph: $graph,
                tier: $tier,
                withKnown: true,
                bound: min($bits, $ceiling),
                low: $this->lowerBounds(graph: $graph, tier: $tier),
            );
            if ($tierBits < $bits) {
                $bits = $tierBits;
                $chosen = $tierPath;
                $combination = PieceCombination::WORDS_FROM_ONE_TIER;
            }
        }
        $finished = [];
        foreach ($chosen as $piece) {
            $finished[] =
                $piece->text !== null
                && $piece->kind !== PieceKind::CHARACTERS
                    ? $piece
                    : $piece->finished(
                        text: implode(
                            separator: '',
                            array: array_slice(
                                array: $characters,
                                offset: $piece->begin,
                                length: $piece->end - $piece->begin,
                            ),
                        ),
                    );
        }
        // Reusing a remembered separator is free; mark the piece accordingly.
        $lastSymbol = null;
        foreach ($finished as $index => $piece) {
            if ($piece->kind !== PieceKind::SYMBOL) {
                continue;
            }
            if ($piece->text === $lastSymbol) {
                $finished[$index] = $piece->asRepeatedSeparator();
            }
            $lastSymbol = $piece->text;
        }
        return [$bits, $finished, $combination];
    }

    /**
     * Filters pieces to respect lowercased capital boundaries: any piece
     * starting at a boundary must be a word, word sequence, leaked password,
     * or context word, and no piece may cross a boundary unless one of its
     * sequence words begins there.
     *
     * @param array<int, list<CandidatePiece>> $pieces
     * @param array<int, true> $breaks
     *
     * @return array<int, list<CandidatePiece>>
     */
    private static function keptAtBreaks(#[SensitiveParameter] array $pieces, array $breaks): array
    {
        $words = [
            PieceKind::WORD->name => true,
            PieceKind::NAME->name => true,
            PieceKind::WORD_SEQUENCE->name => true,
            PieceKind::KNOWN_PASSWORD->name => true,
            PieceKind::CONTEXT_WORD->name => true,
        ];
        foreach ($pieces as $end => $endingHere) {
            $kept = [];
            foreach ($endingHere as $piece) {
                if (
                    isset($breaks[$piece->begin])
                    && !isset($words[$piece->kind->name])
                ) {
                    continue;
                }
                if (
                    !SequencePieceFinder::runsOverBreak(
                        begin: $piece->begin,
                        end: $piece->end,
                        wordBegins: $piece->wordBegins,
                        breaks: $breaks,
                    )
                ) {
                    $kept[] = $piece;
                }
            }
            $pieces[$end] = $kept;
        }
        return $pieces;
    }

    /**
     * Emits each symbol as a piece and every unexplained character run up to
     * `LONGEST_CHARACTER_RUN`. Runs up to `SHORT_RUN` are materialized as
     * pieces (eligible for positional pricing); longer runs are stored only as
     * bit cost and split term indexed by start/end and converted to pieces only
     * if chosen by the shortest path.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     *
     * @return array{array<int, array<int, float>>, array<int, array<int, float>>, array<int, array<int, true>>}
     */
    private function symbolsAndRuns(
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
        array $breaks,
    ): array {
        $length = count(value: $characters);
        $runBits = [];
        $runSplits = [];
        $runWordLike = [];
        $nextBreak = $length;
        for ($begin = $length - 1; $begin >= 0 && $breaks !== []; $begin--) {
            $breakAfter[$begin] = $nextBreak;
            if (isset($breaks[$begin])) {
                $nextBreak = $begin;
            }
        }
        for ($begin = 0; $begin < $length; $begin++) {
            if (isset($breaks[$begin])) {
                // Only a word may begin at a capital boundary.
                continue;
            }
            $reach =
                $begin
                . "\0"
                . implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin,
                        length: self::LONGEST_CHARACTER_RUN,
                    ),
                );
            if (!isset($this->runsFrom[$reach])) {
                $this->runsFrom[$reach] = $this->symbolAndRunsFrom(
                    characters: $characters,
                    begin: $begin,
                    onlyEnd: null,
                );
            }
            [$short, $longBits, $longSplits, $longWordLike] = $this->runsFrom[$reach];
            if ($breaks !== []) {
                // No run may cross a capital boundary.
                $last = $breakAfter[$begin] ?? $length;
                $short = array_values(
                    array: array_filter(
                        array: $short,
                        callback: static fn(#[SensitiveParameter] CandidatePiece $piece): bool => $piece->end <= $last,
                    ),
                );
                $kept = static fn(int $end): bool => $end <= $last;
                $longBits = array_filter(
                    array: $longBits,
                    callback: $kept,
                    mode: ARRAY_FILTER_USE_KEY,
                );
                $longSplits = array_filter(
                    array: $longSplits,
                    callback: $kept,
                    mode: ARRAY_FILTER_USE_KEY,
                );
                $longWordLike = array_filter(
                    array: $longWordLike,
                    callback: $kept,
                    mode: ARRAY_FILTER_USE_KEY,
                );
            }
            foreach ($short as $piece) {
                $pieces[$piece->end][] = $piece;
            }
            if ($longBits !== []) {
                $runBits[$begin] = $longBits;
                $runSplits[$begin] = $longSplits;
                $runWordLike[$begin] = $longWordLike;
            }
        }
        return [$runBits, $runSplits, $runWordLike];
    }

    /**
     * Returns the symbol at `$begin` (if it is one) and every character run
     * starting there: runs up to `SHORT_RUN` as pieces, longer runs as bit
     * costs and split terms keyed by end index, and a flag map marking
     * letter-only runs (`isWordLike`). When `$onlyEnd` is set, emits only the
     * single run ending there as a piece.
     *
     * @param list<string> $characters
     *
     * @return array{list<CandidatePiece>, array<int, float>, array<int, float>, array<int, true>}
     */
    private function symbolAndRunsFrom(
        #[SensitiveParameter] array $characters,
        int $begin,
        ?int $onlyEnd,
    ): array {
        $length = $onlyEnd ?? count(value: $characters);
        $letterPairs = $this->files->letterPairs;
        $fromHere = [];
        $longBits = [];
        $longSplits = [];
        $longWordLike = [];
        $character = $characters[$begin];
        if (
            $onlyEnd === null
            && CharacterClass::of(character: $character)
                === CharacterClass::SYMBOL
        ) {
            $fromHere[] = new CandidatePiece(
                begin: $begin,
                end: $begin + 1,
                kind: PieceKind::SYMBOL,
                text: $character,
                bits: $character === ' ' ? 1.0 : 6.0,
            );
        }
        // Extend the run by one character per step.
        $distinct = [];
        $alphabet = 0;
        $letterBits = 1.0;
        $previous = 0;
        $allLetters = true;
        $capitals = 0;
        $startsWithCapital = false;
        $classes = 0;
        $symbols = [];
        $others = 0;
        $naming = null;
        $lettersOnly = false;
        $namingBase = log(num: 15, base: 2);
        $last = min($length, $begin + self::LONGEST_CHARACTER_RUN);
        for ($end = $begin + 1; $end <= $last; $end++) {
            $next = $characters[$end - 1];
            $class = $this->classOf[$next] ??= CharacterClass::of(character: $next);
            if (!isset($distinct[$next])) {
                $distinct[$next] = true;
                $alphabet = BruteForceAlphabet::firstHolding(
                    characters: $distinct,
                    from: $alphabet,
                );
                $lettersOnly = $this->alphabets[$alphabet]->isLettersOnly();
                if ($class <= CharacterClass::DIGIT) {
                    $classes |= $class;
                } elseif ($class === CharacterClass::SYMBOL) {
                    $symbols[$next] = true;
                } else {
                    $others++;
                }
                $naming = self::unlistedAlphabetNaming(
                    classes: $classes,
                    symbols: $symbols,
                    others: $others,
                );
            }
            if (
                $allLetters
                && (
                    $class === CharacterClass::LOWER_CASE
                    || $class === CharacterClass::CAPITAL
                )
            ) {
                $letter = ord(character: strtolower(string: $next)) - 97;
                $letterBits += $letterPairs->bits(
                    previous: $previous,
                    letter: $letter,
                );
                $previous = $letter + 1;
                if ($class === CharacterClass::CAPITAL) {
                    $capitals++;
                    if ($end === $begin + 1) {
                        $startsWithCapital = true;
                    }
                }
            } else {
                $allLetters = false;
            }
            $runLength = $end - $begin;
            $lettersBits = INF;
            if ($allLetters && $runLength >= 2) {
                $pattern = match (true) {
                    $capitals === 0 => CapitalPattern::LOWER_CASE,
                    $capitals === $runLength => CapitalPattern::ALL_LETTERS,
                    $capitals === 1
                        && $startsWithCapital
                        => CapitalPattern::FIRST_LETTER,
                    default => CapitalPattern::OTHER,
                };
                $lettersBits =
                    $letterBits
                    + CapitalLetters::bits(
                        pattern: $pattern,
                        letters: $runLength,
                        capitals: $capitals,
                    );
            }
            // Custom (unlisted) alphabet: pay log2(15) plus unlistedAlphabetNaming() overhead and the characters themselves.
            if ($naming === null) {
                $unlistedBits = INF;
            } else {
                $unlistedBits = $namingBase + ($runLength * $naming[0]);
                if ($naming[1] !== null) {
                    $unlistedBits += $naming[1];
                }
                if ($naming[2] !== null) {
                    $unlistedBits += $naming[2];
                }
            }
            if ($runLength <= self::SHORT_RUN || $end === $onlyEnd) {
                if ($onlyEnd === null || $end === $onlyEnd) {
                    $fromHere[] = $this->characterRun(
                        begin: $begin,
                        end: $end,
                        alphabet: $alphabet,
                        lettersBits: $lettersBits,
                        unlistedBits: $unlistedBits,
                    );
                }
                continue;
            }
            if ($onlyEnd !== null) {
                continue;
            }
            $bits = $this->alphabetBits[$alphabet][$runLength]
                ?? $this->alphabetBits(alphabet: $alphabet, length: $runLength);
            if ($unlistedBits < $bits) {
                $bits = $unlistedBits;
            }
            if ($lettersBits < $bits) {
                $bits = $lettersBits;
            }
            $longBits[$end] = $bits;
            $longSplits[$end] = BitArithmetic::splitBits(bits: $bits);
            if ($lettersOnly) {
                $longWordLike[$end] = true;
            }
        }
        return [$fromHere, $longBits, $longSplits, $longWordLike];
    }

    /**
     * Prices an unexplained character run as the cheaper of brute-forcing its
     * alphabet (counting all smaller alphabets tried first, or naming a custom
     * alphabet when none fits well) and the letter-bigram model.
     */
    private function characterRun(
        int $begin,
        int $end,
        int $alphabet,
        float $lettersBits,
        float $unlistedBits,
    ): CandidatePiece {
        $alphabetBits = min(
            $this->alphabetBits(alphabet: $alphabet, length: $end - $begin),
            $unlistedBits,
        );
        return new CandidatePiece(
            begin: $begin,
            end: $end,
            kind: PieceKind::CHARACTERS,
            text: null,
            bits: min($alphabetBits, $lettersBits),
            characterModel: $lettersBits < $alphabetBits
                ? CharacterModel::LETTER_PAIRS
                : CharacterModel::ALPHABET,
            alphabet: $this->alphabets[$alphabet],
        );
    }

    /** Cost in bits of `$length` characters from alphabet `$alphabet`, including all smaller alphabets tried before it. */
    private function alphabetBits(int $alphabet, int $length): float
    {
        if (isset($this->alphabetBits[$alphabet][$length])) {
            return $this->alphabetBits[$alphabet][$length];
        }
        $alphabets = $this->alphabets;
        $sum = -INF;
        for ($tried = 0; $tried <= $alphabet; $tried++) {
            $bits = $length * log(num: $alphabets[$tried]->size(), base: 2);
            $sum = $sum === -INF
                ? $bits
                : BitArithmetic::log2SumOfPowers(
                    a: $sum,
                    b: $bits,
                );
        }
        return $this->alphabetBits[$alphabet][$length] = $sum;
    }

    /**
     * Overhead of specifying an unlisted alphabet (aside from run length):
     * per-character bit cost, plus costs of naming its symbols and other
     * characters; returns null when listed alphabets already cover the run.
     * As a run grows character by character, the alphabet is only recomputed
     * when a new distinct character appears.
     *
     * @param array<int|string, true> $symbols
     *
     * @return ?array{float, ?float, ?float}
     */
    private static function unlistedAlphabetNaming(
        int $classes,
        #[SensitiveParameter] array $symbols,
        int $others,
    ): ?array {
        $symbolCount = count(value: $symbols);
        if ($symbolCount + $others === 0) {
            return null;
        }
        $size =
            ($classes & CharacterClass::LOWER_CASE ? 26 : 0)
            + (
                $classes
                & CharacterClass::CAPITAL
                    ? 26
                    : 0
            )
            + (
                $classes
                & CharacterClass::DIGIT
                    ? 10
                    : 0
            )
            + $symbolCount
            + $others;
        $symbolBits = null;
        if ($symbolCount > 0) {
            $place = 0;
            foreach ($symbols as $symbol => $_) {
                $index = strpos(
                    haystack: self::SYMBOLS_BY_POPULARITY,
                    needle: (string)$symbol,
                );
                $place = max(
                    $place,
                    $index === false
                        ? strlen(
                            string: self::SYMBOLS_BY_POPULARITY,
                        )
                        : $index + 1,
                );
            }
            $symbolBits =
                log(num: 33, base: 2)
                + log(num: $place, base: 2)
                + BitArithmetic::log2Choose(
                    from: $place - 1,
                    chosen: $symbolCount - 1,
                );
        }
        $otherBits = $others > 0
            ? log(
                num: BruteForceAlphabet::OTHER_CHARACTERS,
                base: 2,
            )
            + BitArithmetic::log2Choose(
                from: BruteForceAlphabet::OTHER_CHARACTERS,
                chosen: $others,
            ) : null;
        return [log(num: $size, base: 2), $symbolBits, $otherBits];
    }

    /**
     * Detects repeated blocks: from each position, finds the shortest block up
     * to 32 characters repeated immediately after, priced as the block once
     * (cheaper of its own description and the recipe) plus log2 of the repeat
     * count.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    private function repeats(#[SensitiveParameter] array $characters, #[SensitiveParameter] array &$pieces): void
    {
        $length = count(value: $characters);
        for ($begin = 0; $begin + 1 < $length; $begin++) {
            for (
                $period = 1;
                $period <= min(
                    self::LONGEST_REPEATED_BLOCK,
                    intdiv(num1: $length - $begin, num2: 2),
                );
                $period++
            ) {
                $block = array_slice(
                    array: $characters,
                    offset: $begin,
                    length: $period,
                );
                if (
                    $block !== array_slice(
                        array: $characters,
                        offset: $begin + $period,
                        length: $period,
                    )
                ) {
                    continue;
                }
                $insideEarlierRepeat =
                    $begin >= $period
                    && $characters[$begin - 1]
                        === $characters[$begin
                            - 1
                            + $period];
                if ($insideEarlierRepeat) {
                    break;
                }
                $times = 2;
                while (
                    $begin + (($times + 1) * $period) <= $length
                    && array_slice(
                        array: $characters,
                        offset: $begin + ($times * $period),
                        length: $period,
                    ) === $block
                ) {
                    $times++;
                }
                $blockText = implode(separator: '', array: $block);
                if (!isset($this->blockBits[$blockText])) {
                    $this->depth++;
                    [$composedBits] = $this->composed(characters: $block);
                    $recipe = PassphraseRecipe::read(
                        words: $this->files->words,
                        text: $blockText,
                    );
                    $this->depth--;
                    $this->blockBits[$blockText] = $recipe !== null
                        ? min(
                            $composedBits,
                            $recipe[0],
                        ) : $composedBits;
                }
                $bits = $this->blockBits[$blockText];
                for ($typed = 2; $typed <= $times; $typed++) {
                    $pieces[$begin + ($typed * $period)][] = new CandidatePiece(
                        begin: $begin,
                        end: $begin + ($typed * $period),
                        kind: PieceKind::REPEAT,
                        text: implode(
                            separator: '',
                            array: array_slice(
                                array: $characters,
                                offset: $begin,
                                length: $typed * $period,
                            ),
                        ),
                        bits: $bits + log(num: $typed, base: 2),
                        repeatedBlock: $blockText,
                        repeatTimes: $typed,
                        blockBits: round(num: $bits, precision: 2),
                    );
                }
                break;
            }
        }
    }

    /**
     * Detects a repeated block with an incrementing or decrementing counter
     * (e.g., `"password1password2password3"`): priced as one block, the initial
     * number (10^d for d digits), repeat count, one bit for direction, and one
     * bit for kind. Requires at least three repetitions.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    private function countedBlocks(#[SensitiveParameter] array $characters, #[SensitiveParameter] array &$pieces): void
    {
        $length = count(value: $characters);
        $isDigit = static fn(int $at): bool => (
            $at < $length
            && strlen(
                string: $characters[$at],
            ) === 1
            && ctype_digit(text: $characters[$at])
        );
        for ($begin = 0; $begin < $length; $begin++) {
            if ($isDigit($begin) || ($begin > 0 && !$isDigit($begin - 1))) {
                continue;
            }
            for ($blockLength = 1; $blockLength <= 16 && $begin + $blockLength < $length; $blockLength++) {
                if ($isDigit($begin + $blockLength - 1)) {
                    break;
                }
                if (!$isDigit($begin + $blockLength)) {
                    continue;
                }
                $block = array_slice(
                    array: $characters,
                    offset: $begin,
                    length: $blockLength,
                );
                $numberEnd = $begin + $blockLength;
                while (
                    $numberEnd - $begin - $blockLength < 4
                    && $isDigit($numberEnd)
                ) {
                    $numberEnd++;
                }
                $first = implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin + $blockLength,
                        length: $numberEnd - $begin - $blockLength,
                    ),
                );
                if (strlen(string: $first) > 1 && $first[0] === '0') {
                    continue;
                }
                $at = $numberEnd;
                $blocks = 1;
                $current = (int)$first;
                while (
                    $at + $blockLength < $length
                    && array_slice(
                        array: $characters,
                        offset: $at,
                        length: $blockLength,
                    ) === $block
                ) {
                    $written = (string)($current + 1);
                    $next = implode(
                        separator: '',
                        array: array_slice(
                            array: $characters,
                            offset: $at + $blockLength,
                            length: strlen(string: $written),
                        ),
                    );
                    if ($next !== $written) {
                        break;
                    }
                    $at += $blockLength + strlen(string: $written);
                    $current++;
                    $blocks++;
                }
                if ($blocks < 3) {
                    continue;
                }
                $blockText = implode(separator: '', array: $block);
                if (!isset($this->blockBits[$blockText])) {
                    $this->depth++;
                    [$composedBits] = $this->composed(characters: $block);
                    $this->depth--;
                    $this->blockBits[$blockText] = $composedBits;
                }
                $pieces[$at][] = new CandidatePiece(
                    begin: $begin,
                    end: $at,
                    kind: PieceKind::COUNTING,
                    text: null,
                    bits: $this->blockBits[$blockText]
                        + (
                            strlen(string: $first)
                            * log(num: 10, base: 2)
                        )
                        + 1.0
                        + log(num: $blocks, base: 2)
                        + 1.0,
                    repeatedBlock: $blockText,
                    repeatTimes: $blocks,
                );
            }
        }
    }

    /**
     * Applies measured positional pricing to symbols and 1- to 4-digit numbers:
     * trailing, leading, or between pieces (separators; digits in the middle
     * keep their unmeasured cost). Digit-only runs at the start/end and single
     * symbols anywhere follow the same rule. A piece spanning the entire
     * string retains its own price.
     *
     * @param array<int, list<CandidatePiece>> $pieces
     * @param list<string> $characters
     */
    private function priceWhereTheyStand(
        #[SensitiveParameter] array &$pieces,
        int $length,
        #[SensitiveParameter] array $characters,
    ): void {
        $habits = $this->files->habitPrices;
        foreach ($pieces as $end => $endingHere) {
            foreach ($endingHere as $index => $piece) {
                $atStart = $piece->begin === 0;
                $atEnd = $piece->end === $length;
                if ($atStart && $atEnd) {
                    continue;
                }
                $kind = $piece->kind;
                $text = $piece->text;
                if (
                    $kind === PieceKind::CHARACTERS
                    && $piece->end - $piece->begin <= 4
                ) {
                    $text = implode(
                        separator: '',
                        array: array_slice(
                            array: $characters,
                            offset: $piece->begin,
                            length: $piece->end - $piece->begin,
                        ),
                    );
                    if (($atStart || $atEnd) && ctype_digit(text: $text)) {
                        $kind = PieceKind::NUMBER;
                    } elseif (
                        strlen(string: $text) === 1
                        && CharacterClass::of(
                            character: $text,
                        ) === CharacterClass::SYMBOL
                    ) {
                        $kind = PieceKind::SYMBOL;
                    }
                }
                $place = $atEnd
                    ? PiecePlace::END
                    : (
                        $atStart
                            ? PiecePlace::START
                            : PiecePlace::BETWEEN
                    );
                if ($kind === PieceKind::SYMBOL) {
                    $symbolIndex = HabitPrices::symbolIndex(
                        symbol: (string)$text,
                    );
                    if ($symbolIndex === null) {
                        continue;
                    }
                    $bits = match ($place) {
                        PiecePlace::END => $habits->symbolAtEnd(
                            symbolIndex: $symbolIndex,
                        ),
                        PiecePlace::START => $habits->symbolAtStart(
                            symbolIndex: $symbolIndex,
                        ),
                        PiecePlace::BETWEEN => $habits->separator(
                            symbolIndex: $symbolIndex,
                        ),
                    };
                    $pieces[$end][$index] = $piece->pricedWhereItStands(
                        kind: $kind,
                        text: (string)$text,
                        bits: $bits,
                        place: $place,
                    );
                    continue;
                }
                $isShortNumber =
                    (
                        $kind === PieceKind::NUMBER
                        || $kind === PieceKind::YEAR
                    )
                    && strlen(string: (string)$text) <= 4;
                if (!$isShortNumber) {
                    continue;
                }
                $text = (string)$text;
                $digits = strlen(string: $text);
                $value = (int)$text;
                if ($place === PiecePlace::BETWEEN) {
                    // Digits between other pieces were not measured, so keep their unmeasured price.
                    $unmeasured = $kind === PieceKind::YEAR
                        ? log(
                            num: 150,
                            base: 2,
                        ) : $digits * log(num: 10, base: 2);
                    $bits =
                        $unmeasured
                        + BitArithmetic::splitBits(
                            bits: $unmeasured,
                        )
                        + self::KIND_BITS;
                } else {
                    $measured = $atStart && $digits <= 2
                        ? $habits->digitsAtStart(digits: $digits, value: $value)
                        : $habits->digitsAtEnd(digits: $digits, value: $value);
                    if ($atStart && $digits > 2) {
                        // Leading digits use the estimated cost for "12".
                        $measured +=
                            $habits->digitsAtStart(
                                digits: 2,
                                value: 12,
                            ) - $habits->digitsAtEnd(digits: 2, value: 12);
                    }
                    $bits = min(
                        $measured,
                        self::DIGITS_MEDIAN_SHIFT[$digits],
                        $kind === PieceKind::YEAR
                            ? self::YEAR_MEDIAN_SHIFT
                            : INF,
                    );
                }
                $pieces[$end][$index] = $piece->pricedWhereItStands(
                    kind: $kind,
                    text: $text,
                    bits: $bits,
                    place: $place,
                );
            }
        }
    }

    /**
     * Prices chained word endings: a number followed by 1–4 symbols (e.g.,
     * `"Summer2023!"`, `"Temp2024!@#"`), or a symbol followed by a number
     * (e.g., `"Gabriel@2023"`). Each combines the trailing number cost with the
     * measured cost of the adjacent symbols—much cheaper than a standalone
     * trailing symbol (4.7 bits for `"!"` after a year vs. 10.0 after a word)
     * because users commonly pair them.
     *
     * @param array<int, list<CandidatePiece>> $pieces
     * @param list<string> $characters
     */
    private function chainedEndings(
        #[SensitiveParameter] array &$pieces,
        int $length,
        #[SensitiveParameter] array $characters,
    ): void {
        if ($length < 3) {
            return;
        }
        $prices = $this->files->patternPrices;
        // Number followed by one to four trailing symbols ("Summer2023!", "Temp2024!@#").
        $tail = '';
        for ($tailLength = 1; $tailLength <= min(self::LONGEST_SYMBOL_TAIL, $length - 2); $tailLength++) {
            $symbol = $characters[$length - $tailLength];
            if (
                CharacterClass::of(character: $symbol)
                !== CharacterClass::SYMBOL
            ) {
                break;
            }
            $tail = $symbol . $tail;
            foreach ($pieces[$length - $tailLength] as $number) {
                $isShortNumber =
                    (
                        $number->kind === PieceKind::NUMBER
                        || $number->kind === PieceKind::YEAR
                    )
                    && $number->begin > 0
                    && strlen(string: (string)$number->text) <= 4;
                if (!$isShortNumber) {
                    continue;
                }
                $after = $prices->bits(
                    key: PatternPriceFile::SYMBOL_AFTER_NUMBER
                        . self::numberClass(digits: (string)$number->text)
                        . '|'
                        . $tail,
                );
                if ($after !== null) {
                    $pieces[$length][] = new CandidatePiece(
                        begin: $number->begin,
                        end: $length,
                        kind: $number->kind,
                        text: $number->text . $tail,
                        bits: $this->digitsAtEndBits(
                            digits: (string)$number->text,
                            isYear: $number->kind === PieceKind::YEAR,
                        ) + $after,
                        priceIncludesJunction: true,
                        place: PiecePlace::END,
                    );
                }
                // Separator before the number as well ("Machines@2019!"): separator's measured cost plus the trailing symbols after a separated number.
                $separatorAt = $number->begin - 1;
                if (
                    $separatorAt < 1
                    || CharacterClass::of(character: $characters[$separatorAt])
                        !== CharacterClass::SYMBOL
                ) {
                    continue;
                }
                $numberClass = self::numberClass(
                    digits: (string)$number->text,
                );
                $before = $prices->bits(
                    key: PatternPriceFile::SEPARATOR_BEFORE_NUMBER
                        . $numberClass
                        . '|'
                        . $characters[$separatorAt],
                );
                $afterSeparated = $prices->bits(
                    key: PatternPriceFile::SYMBOL_AFTER_NUMBER
                        . 'separated-'
                        . $numberClass
                        . '|'
                        . $tail,
                );
                if ($before !== null && $afterSeparated !== null) {
                    $pieces[$length][] = new CandidatePiece(
                        begin: $separatorAt,
                        end: $length,
                        kind: $number->kind,
                        text: $characters[$separatorAt] . $number->text . $tail,
                        bits: $this->digitsAtEndBits(
                            digits: (string)$number->text,
                            isYear: $number->kind === PieceKind::YEAR,
                        )
                            + $before
                            + $afterSeparated,
                        priceIncludesJunction: true,
                        place: PiecePlace::END,
                    );
                }
            }
        }
        // Symbol followed by a trailing number.
        foreach ($pieces[$length] as $number) {
            $isShortNumber =
                (
                    $number->kind === PieceKind::NUMBER
                    || $number->kind === PieceKind::YEAR
                )
                && $number->begin > 1
                && strlen(string: (string)$number->text) <= 4
                && ctype_digit(text: (string)$number->text);
            if (!$isShortNumber) {
                continue;
            }
            $symbol = $characters[$number->begin - 1];
            if (
                CharacterClass::of(character: $symbol)
                !== CharacterClass::SYMBOL
            ) {
                continue;
            }
            $before = $prices->bits(
                key: PatternPriceFile::SEPARATOR_BEFORE_NUMBER
                    . self::numberClass(digits: (string)$number->text)
                    . '|'
                    . $symbol,
            );
            if ($before !== null) {
                $pieces[$length][] = new CandidatePiece(
                    begin: $number->begin - 1,
                    end: $length,
                    kind: $number->kind,
                    text: $symbol . $number->text,
                    bits: $this->digitsAtEndBits(
                        digits: (string)$number->text,
                        isYear: $number->kind === PieceKind::YEAR,
                    ) + $before,
                    priceIncludesJunction: true,
                    place: PiecePlace::END,
                );
            }
        }
    }

    /** Returns true if trailing digits are priced as a year (1950 to 2026) rather than a general number. */
    private static function numberClass(#[SensitiveParameter] string $digits): string
    {
        return strlen(string: $digits) === 4
        && $digits >= '1950'
        && $digits <= '2026'
            ? 'year'
            : 'other';
    }

    /** Returns the measured cost of 1–4 trailing digits, capped at the medians used by `priceWhereTheyStand`. */
    private function digitsAtEndBits(#[SensitiveParameter] string $digits, bool $isYear): float
    {
        $count = strlen(string: $digits);
        return min(
            $this->files->habitPrices->digitsAtEnd(
                digits: $count,
                value: (int)$digits,
            ),
            self::DIGITS_MEDIAN_SHIFT[$count],
            $isYear ? self::YEAR_MEDIAN_SHIFT : INF,
        );
    }

    /**
     * Returns separators tracked by the search: the most common symbols used
     * at least twice, preceded by the empty string.
     *
     * @param list<string> $characters
     *
     * @return list<string>
     */
    private static function rememberedSeparators(#[SensitiveParameter] array $characters): array
    {
        $symbolCounts = [];
        foreach ($characters as $character) {
            if (
                CharacterClass::of(character: $character)
                === CharacterClass::SYMBOL
            ) {
                $symbolCounts[$character] =
                    ($symbolCounts[$character] ?? 0)
                    + 1;
            }
        }
        arsort(array: $symbolCounts);
        $remembered = [''];
        foreach ($symbolCounts as $symbol => $count) {
            if (
                $count >= 2
                && count(value: $remembered)
                    <= self::MOST_REMEMBERED_SEPARATORS
            ) {
                $remembered[] = (string)$symbol;
            }
        }
        return $remembered;
    }

    /**
     * Selects the power-of-two tier for the one-tier search: the tier of the
     * rarest word on the cheapest path found without leaked passwords when that
     * path has at least two words, or null otherwise. Choosing without leaked
     * passwords ensures a larger file can only add cheaper readings, never
     * change which tier is evaluated.
     *
     * @param list<CandidatePiece> $path
     */
    private static function tierOfWords(#[SensitiveParameter] array $path): ?int
    {
        $words = 0;
        $rarest = 0.0;
        foreach ($path as $piece) {
            if (
                $piece->kind === PieceKind::WORD
                || $piece->kind === PieceKind::NAME
            ) {
                $words++;
                $rarest = max($rarest, $piece->rankBits);
            }
        }
        return $words >= 2 ? max(1, (int)ceil(num: $rarest)) : null;
    }

    /**
     * Finds the cheapest path of pieces and its cost under one of two models,
     * each solved exactly so adding pieces can only lower cost.
     *
     * - **Product (`$tier === null`):** every piece pays its bits and split
     *   term; each piece after the first pays a kind-transition cost (or join
     *   cost between consecutive words); positionally measured symbols/digits
     *   pay only their measured price; reused separators are free; one piece,
     *   the one the attacker tries first, goes without its split term (the
     *   search may pick any one, so it drops the largest); and a capital-first
     *   word gets a discount when followed by a measured
     *   trailing ending ("Word!" measured 11.03 bits vs. 5.05 + 9.98).
     * - **Tier (`$tier` set):** every word within the tier is drawn from 2^tier
     *   words with no split or join cost between them, paying the tier choice
     *   once; separators between words cost at most log2(10); other pieces pay
     *   product costs. At least two words must come from the tier.
     *
     * State encodes the last remembered separator, last piece kind, and either
     * the split-omitted/capital-discount flags (product) or tier word count
     * (tier). Branch-and-bound pruning drops partial paths whose cost plus
     * `lowerBounds()` exceeds the best known complete path (`$bound` or the
     * cheapest whole-string piece). Exact whenever the result is under `$bound`;
     * otherwise returns INF or a value at least `$bound`.
     *
     * @param array<int, array<int, float>> $low Lower bounds returned by `lowerBounds()`.
     *
     * @return array{float, list<CandidatePiece>}
     */
    private function cheapestPath(
        #[SensitiveParameter] PieceGraph $graph,
        ?int $tier,
        bool $withKnown,
        float $bound,
        array $low,
    ): array {
        $length = count(value: $graph->characters);
        $pieces = $graph->byEnd;
        $runBits = $graph->runBits;
        $rememberedIndex = array_flip(array: $graph->remembered);
        $tierSeparatorBits = log(num: self::TIER_SEPARATOR_CHOICES, base: 2);
        // Any single whole-string piece immediately provides an upper bound.
        if ($tier === null) {
            foreach ($pieces[$length] as $piece) {
                if (
                    $piece->begin === 0
                    && (
                        $withKnown
                        || $piece->kind !== PieceKind::KNOWN_PASSWORD
                    )
                ) {
                    $bound = min($bound, $piece->bits);
                }
            }
            if (isset($runBits[0][$length])) {
                $bound = min($bound, $runBits[0][$length]);
            }
        }
        // Start with a tight bound above the minimum possible cost, then widen; any path found within the limit is guaranteed optimal.
        $least = $low[0][0];
        foreach ([$least + 4.0, $least + 16.0, $bound] as $within) {
            if ($within > $bound) {
                $within = $bound;
            }
            // Margin accounts for floating-point rounding in sums.
            $found = $this->pathWithin(
                graph: $graph,
                tier: $tier,
                withKnown: $withKnown,
                low: $low,
                limit: $within + 1e-9,
                rememberedIndex: $rememberedIndex,
                tierSeparatorBits: $tierSeparatorBits,
            );
            if ($found[0] <= $within + 1e-9 || $within >= $bound) {
                return $found;
            }
        }
        return [INF, []];
    }

    /**
     * Finds the cheapest path whose states (cost + lower bound) all remain
     * within `$limit`: guaranteed globally optimal if under `$limit`, otherwise
     * returns INF or a costlier path.
     *
     * @param array<int, array<int, float>> $low
     * @param array<string, int> $rememberedIndex
     *
     * @return array{float, list<CandidatePiece>}
     */
    private function pathWithin(
        #[SensitiveParameter] PieceGraph $graph,
        ?int $tier,
        bool $withKnown,
        array $low,
        float $limit,
        #[SensitiveParameter] array $rememberedIndex,
        float $tierSeparatorBits,
    ): array {
        $length = count(value: $graph->characters);
        $pieces = $graph->byEnd;
        $runBits = $graph->runBits;
        $runSplits = $graph->runSplits;
        $runWordLike = $graph->runWordLike;
        $remembered = $graph->remembered;
        $slotOf = self::slotsOfStates(separators: count(value: $remembered));
        $start = self::state(
            separator: 0,
            last: self::AT_START,
            flagA: 0,
            flagB: 0,
        );
        /** @var array<int, array<int, float>> $best */
        $best = [0 => [$start => 0.0]];
        /** @var array<int, array<int, array{int, int}>> $back */
        $back = [];
        for ($end = 1; $end <= $length; $end++) {
            $here = [];
            $backHere = [];
            $lowHere = $low[$end];
            foreach ($pieces[$end] as $index => $piece) {
                $from = $best[$piece->begin] ?? null;
                if (
                    $from === null
                    || (
                        !$withKnown
                        && $piece->kind === PieceKind::KNOWN_PASSWORD
                    )
                ) {
                    continue;
                }
                $measured = $piece->priceIncludesJunction;
                $bits = $piece->bits;
                if ($piece->kind === PieceKind::SYMBOL) {
                    $to = $rememberedIndex[$piece->text] ?? 0;
                    if (
                        $tier !== null
                        && $piece->place === PiecePlace::BETWEEN
                    ) {
                        $bits = min($bits, $tierSeparatorBits);
                        $measured = true;
                    }
                    foreach ($from as $state => $reached) {
                        $flags = $state % 6;
                        $last =
                            intdiv(num1: $state, num2: 6)
                            % self::LAST_KINDS;
                        $separator = intdiv(
                            num1: $state,
                            num2: 6 * self::LAST_KINDS,
                        );
                        if (
                            $separator > 0
                            && $remembered[$separator] === $piece->text
                        ) {
                            $cost = 0.0;
                            $nextLast = $last;
                        } else {
                            $cost =
                                $measured
                                || $last === self::AT_START
                                || $last === self::AFTER_MEASURED
                                    ? $bits
                                    : $bits
                                    + self::KIND_BITS;
                            $nextLast = !$measured && $last === self::AT_START
                                ? self::AFTER_ORDINARY
                                : $last;
                        }
                        self::offer(
                            here: $here,
                            backHere: $backHere,
                            next: ((($to * self::LAST_KINDS) + $nextLast) * 6)
                                + $flags,
                            value: $reached + $cost,
                            index: $index,
                            state: $state,
                            lowHere: $lowHere,
                            slotOf: $slotOf,
                            limit: $limit,
                        );
                    }
                    continue;
                }
                $isWordLike = $piece->isWordLike();
                $isTierWord =
                    $tier !== null
                    && (
                        $piece->kind === PieceKind::WORD
                        || $piece->kind === PieceKind::NAME
                    )
                    && $piece->rankBits <= $tier;
                $split = $measured || $isTierWord
                    ? 0.0
                    : BitArithmetic::splitBits(bits: $bits);
                $nextLast = $isTierWord
                    ? self::AFTER_TIER_WORD
                    : (
                        $measured
                            ? self::AFTER_MEASURED
                            : (
                                $isWordLike
                                    ? self::AFTER_WORD
                                    : self::AFTER_ORDINARY
                            )
                    );
                $discount =
                    $tier === null
                    && $piece->capitals === CapitalPattern::FIRST_LETTER
                    && (
                        $piece->kind === PieceKind::WORD
                        || $piece->kind === PieceKind::NAME
                        || $piece->kind === PieceKind::KNOWN_PASSWORD
                    )
                        ? min(
                            self::CAPITAL_WITH_ENDING_DISCOUNT,
                            $piece->capitalBits,
                        ) : null;
                foreach ($from as $state => $reached) {
                    $flagB = $state % 2;
                    $flagA = intdiv(num1: $state, num2: 2) % 3;
                    $last = intdiv(num1: $state, num2: 6) % self::LAST_KINDS;
                    $separator = intdiv(
                        num1: $state,
                        num2: 6 * self::LAST_KINDS,
                    );
                    $freshStart =
                        $last === self::AT_START
                        || $last === self::AFTER_MEASURED;
                    $base = (($separator * self::LAST_KINDS) + $nextLast) * 6;
                    if ($isTierWord) {
                        $cost =
                            $tier + $bits - $piece->rankBits
                            + (
                                $flagA === 0
                                    ? self::TIER_CHOICE_BITS
                                    : 0.0
                            )
                            + (
                                !$freshStart
                                && $last !== self::AFTER_TIER_WORD
                                    ? self::KIND_BITS
                                    : 0.0
                            );
                        self::offer(
                            here: $here,
                            backHere: $backHere,
                            next: $base + (min(2, $flagA + 1) * 2) + $flagB,
                            value: $reached + $cost,
                            index: $index,
                            state: $state,
                            lowHere: $lowHere,
                            slotOf: $slotOf,
                            limit: $limit,
                        );
                        continue;
                    }
                    if ($measured || $freshStart) {
                        $junction = 0.0;
                    } elseif (
                        (
                            $last === self::AFTER_WORD
                            || $last === self::AFTER_TIER_WORD
                        )
                        && $isWordLike
                    ) {
                        $junction = self::WORD_JOIN_BITS;
                    } else {
                        $junction = self::KIND_BITS;
                    }
                    $cost = $bits + $split + $junction;
                    self::offer(
                        here: $here,
                        backHere: $backHere,
                        next: $base + ($flagA * 2) + $flagB,
                        value: $reached + $cost,
                        index: $index,
                        state: $state,
                        lowHere: $lowHere,
                        slotOf: $slotOf,
                        limit: $limit,
                    );
                    if ($tier !== null) {
                        continue;
                    }
                    // One piece, the one the attacker tries first, goes without its split term. The search may pick any one, so it drops the largest.
                    $isExempt = !$measured && $flagA === 0;
                    if ($isExempt) {
                        self::offer(
                            here: $here,
                            backHere: $backHere,
                            next: $base + 2 + $flagB,
                            value: $reached + $bits + $junction,
                            index: $index,
                            state: $state,
                            lowHere: $lowHere,
                            slotOf: $slotOf,
                            limit: $limit,
                        );
                    }
                    if ($discount !== null && $flagB === 0) {
                        self::offer(
                            here: $here,
                            backHere: $backHere,
                            next: $base + ($flagA * 2) + 1,
                            value: $reached + $cost - $discount,
                            index: $index,
                            state: $state,
                            lowHere: $lowHere,
                            slotOf: $slotOf,
                            limit: $limit,
                        );
                        if ($isExempt) {
                            self::offer(
                                here: $here,
                                backHere: $backHere,
                                next: $base + 3,
                                value: $reached + $bits + $junction - $discount,
                                index: $index,
                                state: $state,
                                lowHere: $lowHere,
                                slotOf: $slotOf,
                                limit: $limit,
                            );
                        }
                    }
                }
            }
            // Longer runs ending here: ordinary pieces, or word-like if letters only (`isWordLike`); encoded as `-1 - startIndex`.
            for ($begin = max(0, $end - self::LONGEST_CHARACTER_RUN); $begin <= $end - self::SHORT_RUN - 1; $begin++) {
                $from = $best[$begin] ?? null;
                if ($from === null || !isset($runBits[$begin][$end])) {
                    continue;
                }
                $bits = $runBits[$begin][$end];
                $split = $runSplits[$begin][$end];
                $isWordLike = isset($runWordLike[$begin][$end]);
                $nextLast = $isWordLike
                    ? self::AFTER_WORD
                    : self::AFTER_ORDINARY;
                foreach ($from as $state => $reached) {
                    $flagB = $state % 2;
                    $flagA = intdiv(num1: $state, num2: 2) % 3;
                    $last = intdiv(num1: $state, num2: 6) % self::LAST_KINDS;
                    $separator = intdiv(
                        num1: $state,
                        num2: 6 * self::LAST_KINDS,
                    );
                    if (
                        $last === self::AT_START
                        || $last === self::AFTER_MEASURED
                    ) {
                        $junction = 0.0;
                    } elseif (
                        $isWordLike
                        && (
                            $last === self::AFTER_WORD
                            || $last === self::AFTER_TIER_WORD
                        )
                    ) {
                        $junction = self::WORD_JOIN_BITS;
                    } else {
                        $junction = self::KIND_BITS;
                    }
                    $base = (($separator * self::LAST_KINDS) + $nextLast) * 6;
                    self::offer(
                        here: $here,
                        backHere: $backHere,
                        next: $base + ($flagA * 2) + $flagB,
                        value: $reached + $bits + $split + $junction,
                        index: -1 - $begin,
                        state: $state,
                        lowHere: $lowHere,
                        slotOf: $slotOf,
                        limit: $limit,
                    );
                    if ($tier === null && $flagA === 0) {
                        self::offer(
                            here: $here,
                            backHere: $backHere,
                            next: $base + 2 + $flagB,
                            value: $reached + $bits + $junction,
                            index: -1 - $begin,
                            state: $state,
                            lowHere: $lowHere,
                            slotOf: $slotOf,
                            limit: $limit,
                        );
                    }
                }
            }
            if ($here !== []) {
                $best[$end] = $here;
                $back[$end] = $backHere;
            }
        }
        $finalState = null;
        $finalBits = INF;
        foreach ($best[$length] ?? [] as $state => $value) {
            $flagB = $state % 2;
            $flagA = intdiv(num1: $state, num2: 2) % 3;
            $lastIndex = $back[$length][$state][0];
            // The capital discount applies only when ending with a measured piece; tier mode requires at least two tier words.
            $isValid = $tier === null
                ? $flagB === 0
                || (
                    $lastIndex >= 0
                    && $pieces[$length][$lastIndex]->priceIncludesJunction
                )
                : $flagA === 2;
            if ($isValid && $value < $finalBits) {
                $finalBits = $value;
                $finalState = $state;
            }
        }
        if ($finalState === null) {
            return [INF, []];
        }
        $path = [];
        $end = $length;
        $state = $finalState;
        while ($end > 0) {
            [$index, $previous] = $back[$end][$state];
            if ($index >= 0) {
                $piece = $pieces[$end][$index];
            } else {
                [[$piece]] = $this->symbolAndRunsFrom(
                    characters: $graph->characters,
                    begin: -1 - $index,
                    onlyEnd: $end,
                );
            }
            array_unshift($path, $piece);
            $end = $piece->begin;
            $state = $previous;
        }
        return [max(0.0, $finalBits), $path];
    }

    /**
     * Computes admissible lower bounds on remaining path cost from each index
     * to the end, indexed by remembered separator, last piece kind (fresh/
     * measured, ordinary, or word), and the two product flags at slot
     * `(($separator * 3 + $lastKind) * 4) + $flagA * 2 + $flagB` (tier mode
     * fills all four flag slots identically). Junction costs match the search,
     * except tier words join free and omit the tier-choice cost; symbols are
     * free only when matching the remembered separator; split omission and
     * capital discount apply only where still available; unmeasured symbols
     * keep a fresh start fresh. Because every bound is at most any real suffix
     * cost, pruning never discards an optimal path. Leaked passwords are always
     * included so one bound serves both searches.
     *
     * @return array<int, array<int, float>>
     */
    private function lowerBounds(#[SensitiveParameter] PieceGraph $graph, ?int $tier): array
    {
        $length = count(value: $graph->characters);
        $rememberedIndex = array_flip(array: $graph->remembered);
        $tierSeparatorBits = log(num: self::TIER_SEPARATOR_CHOICES, base: 2);
        $runBits = $graph->runBits;
        $runSplits = $graph->runSplits;
        $runWordLike = $graph->runWordLike;
        $remembered = $graph->remembered;
        $slots = 12 * count(value: $remembered);
        $low = [
            $length => array_fill(
                start_index: 0,
                count: $slots,
                value: 0.0,
            ),
        ];
        // Junction cost for an unmeasured piece after each prior kind: [fresh, ordinary, word].
        $ordinaryJoin = [0.0, self::KIND_BITS, self::KIND_BITS];
        $wordJoin = [0.0, self::KIND_BITS, self::WORD_JOIN_BITS];
        for ($begin = $length - 1; $begin >= 0; $begin--) {
            $l = array_fill(start_index: 0, count: $slots, value: INF);
            foreach ($graph->byBegin[$begin] as $piece) {
                $after = $low[$piece->end];
                $bits = $piece->bits;
                if ($piece->kind === PieceKind::SYMBOL) {
                    $measured = $piece->priceIncludesJunction;
                    if (
                        $tier !== null
                        && $piece->place === PiecePlace::BETWEEN
                    ) {
                        $bits = min($bits, $tierSeparatorBits);
                        $measured = true;
                    }
                    $to = 12 * ($rememberedIndex[$piece->text] ?? 0);
                    for ($s = 0; $s < $slots; $s += 12) {
                        $isFree =
                            $s > 0
                            && $remembered[intdiv(num1: $s, num2: 12)]
                                === $piece->text;
                        for ($c = 0; $c < 3; $c++) {
                            $cost = $isFree
                                ? 0.0
                                : (
                                    $measured || $c === 0
                                        ? $bits
                                        : $bits
                                            + self::KIND_BITS
                                );
                            $from = $s + (4 * $c);
                            $into = ($isFree ? $s : $to) + (4 * $c);
                            for ($k = 0; $k < 4; $k++) {
                                $v = $cost + $after[$into + $k];
                                if ($v < $l[$from + $k]) {
                                    $l[$from + $k] = $v;
                                }
                            }
                        }
                    }
                    continue;
                }
                $measured = $piece->priceIncludesJunction;
                $isWordLike = $piece->isWordLike();
                $joins = $measured
                    ? [0.0, 0.0, 0.0]
                    : (
                        $isWordLike
                            ? $wordJoin
                            : $ordinaryJoin
                    );
                // Resulting piece kind: fresh after a measured piece, word after a word-like piece.
                $into = $measured ? 0 : ($isWordLike ? 8 : 4);
                if ($tier !== null) {
                    $isTierWord =
                        (
                            $piece->kind === PieceKind::WORD
                            || $piece->kind === PieceKind::NAME
                        )
                        && $piece->rankBits <= $tier;
                    if ($isTierWord) {
                        $joins = [0.0, 0.0, 0.0];
                        $into = 8;
                        $cost = $tier + $bits - $piece->rankBits;
                    } else {
                        $cost = $measured
                            ? $bits
                            : $bits
                            + BitArithmetic::splitBits(bits: $bits);
                    }
                    for ($s = 0; $s < $slots; $s += 12) {
                        $rest = $cost + $after[$s + $into];
                        for ($c = 0; $c < 3; $c++) {
                            $v = $rest + $joins[$c];
                            if ($v < $l[$s + (4 * $c)]) {
                                $l[$s + (4 * $c)] = $v;
                            }
                        }
                    }
                    continue;
                }
                if ($measured) {
                    for ($s = 0; $s < $slots; $s += 12) {
                        for ($k = 0; $k < 4; $k++) {
                            $v = $bits + $after[$s + $k];
                            for ($c = 0; $c < 12; $c += 4) {
                                if ($v < $l[$s + $c + $k]) {
                                    $l[$s + $c + $k] = $v;
                                }
                            }
                        }
                    }
                    continue;
                }
                $paid = $bits + BitArithmetic::splitBits(bits: $bits);
                $discount =
                    $piece->capitals === CapitalPattern::FIRST_LETTER
                    && (
                        $piece->kind === PieceKind::WORD
                        || $piece->kind === PieceKind::NAME
                        || $piece->kind === PieceKind::KNOWN_PASSWORD
                    )
                        ? min(
                            self::CAPITAL_WITH_ENDING_DISCOUNT,
                            $piece->capitalBits,
                        ) : null;
                for ($s = 0; $s < $slots; $s += 12) {
                    $a = $s + $into;
                    // flagA == 0: split term may still be omitted; flagB == 0: capital discount may still be applied.
                    $c0 = min($paid + $after[$a], $bits + $after[$a + 2]);
                    $c1 = min($paid + $after[$a + 1], $bits + $after[$a + 3]);
                    $c2 = $paid + $after[$a + 2];
                    $c3 = $paid + $after[$a + 3];
                    if ($discount !== null) {
                        $c0 = min(
                            $c0,
                            $paid - $discount + $after[$a + 1],
                            $bits - $discount + $after[$a + 3],
                        );
                        $c2 = min($c2, $paid - $discount + $after[$a + 3]);
                    }
                    for ($c = 0; $c < 3; $c++) {
                        $j = $joins[$c];
                        $at = $s + (4 * $c);
                        if ($c0 + $j < $l[$at]) {
                            $l[$at] = $c0 + $j;
                        }
                        if ($c1 + $j < $l[$at + 1]) {
                            $l[$at + 1] = $c1 + $j;
                        }
                        if ($c2 + $j < $l[$at + 2]) {
                            $l[$at + 2] = $c2 + $j;
                        }
                        if ($c3 + $j < $l[$at + 3]) {
                            $l[$at + 3] = $c3 + $j;
                        }
                    }
                }
            }
            if (isset($runBits[$begin])) {
                // Best run continuation to the end, separating word-like runs (which pay a higher word-join cost); prior kind cost is added afterward.
                // Indexed by resulting kind: ordinary runs start at 0, word-like runs start at $slots.
                $runBest = array_fill(
                    start_index: 0,
                    count: 2 * $slots,
                    value: INF,
                );
                $splits = $runSplits[$begin];
                $wordLike = $runWordLike[$begin] ?? [];
                foreach ($runBits[$begin] as $end => $bits) {
                    $after = $low[$end];
                    $paid = $bits + $splits[$end];
                    $isWordLike = isset($wordLike[$end]);
                    $into = $isWordLike ? 8 : 4;
                    $kept = $isWordLike ? $slots : 0;
                    for ($s = 0; $s < $slots; $s += 12) {
                        $a = $s + $into;
                        $v = $paid + $after[$a];
                        if ($tier === null) {
                            // Omit split term: transition flagA from 0 to 1.
                            $w = $bits + $after[$a + 2];
                            if ($w < $v) {
                                $v = $w;
                            }
                            $v1 = $paid + $after[$a + 1];
                            $w = $bits + $after[$a + 3];
                            if ($w < $v1) {
                                $v1 = $w;
                            }
                            if ($v1 < $runBest[$kept + $s + 1]) {
                                $runBest[$kept + $s + 1] = $v1;
                            }
                            $v2 = $paid + $after[$a + 2];
                            if ($v2 < $runBest[$kept + $s + 2]) {
                                $runBest[$kept + $s + 2] = $v2;
                            }
                            $v3 = $paid + $after[$a + 3];
                            if ($v3 < $runBest[$kept + $s + 3]) {
                                $runBest[$kept + $s + 3] = $v3;
                            }
                        }
                        if ($v < $runBest[$kept + $s]) {
                            $runBest[$kept + $s] = $v;
                        }
                    }
                }
                for ($s = 0; $s < $slots; $s += 12) {
                    for ($k = 0; $k < 4; $k++) {
                        $o = $runBest[$s + $k];
                        $w = $runBest[$slots + $s + $k];
                        $fresh = $o < $w ? $o : $w;
                        $afterOrdinary = ($o < $w ? $o : $w) + self::KIND_BITS;
                        $afterWord = min(
                            $o + self::KIND_BITS,
                            $w + self::WORD_JOIN_BITS,
                        );
                        if ($fresh < $l[$s + $k]) {
                            $l[$s + $k] = $fresh;
                        }
                        if ($afterOrdinary < $l[$s + 4 + $k]) {
                            $l[$s + 4 + $k] = $afterOrdinary;
                        }
                        if ($afterWord < $l[$s + 8 + $k]) {
                            $l[$s + 8 + $k] = $afterWord;
                        }
                    }
                }
            }
            if ($tier !== null) {
                for ($at = 0; $at < $slots; $at += 4) {
                    $l[$at + 1] = $l[$at + 2] = $l[$at + 3] = $l[$at];
                }
            }
            $low[$begin] = $l;
        }
        return $low;
    }

    /**
     * Maps each search state to its corresponding slot in `lowerBounds()`.
     *
     * @return array<int, int>
     */
    private static function slotsOfStates(int $separators): array
    {
        $kindOfLast = [
            self::AFTER_ORDINARY => 1,
            self::AFTER_WORD => 2,
            self::AFTER_MEASURED => 0,
            self::AT_START => 0,
            self::AFTER_TIER_WORD => 2,
        ];
        $slots = [];
        for ($separator = 0; $separator < $separators; $separator++) {
            foreach ($kindOfLast as $last => $kind) {
                for ($flagA = 0; $flagA < 3; $flagA++) {
                    for ($flagB = 0; $flagB < 2; $flagB++) {
                        $slots[self::state(
                            separator: $separator,
                            last: $last,
                            flagA: $flagA,
                            flagB: $flagB,
                        )] =
                            ((($separator * 3) + $kind) * 4)
                            + (min(1, $flagA) * 2)
                            + $flagB;
                    }
                }
            }
        }
        return $slots;
    }

    /**
     * Records `$value` for state `$next` at the current position if it improves
     * on the best known cost and can still stay within the search limit.
     *
     * @param array<int, float> $here
     * @param array<int, array{int, int}> $backHere
     * @param array<int, float> $lowHere
     * @param array<int, int> $slotOf
     */
    private static function offer(
        #[SensitiveParameter] array &$here,
        #[SensitiveParameter] array &$backHere,
        int $next,
        float $value,
        int $index,
        int $state,
        array $lowHere,
        array $slotOf,
        float $limit,
    ): void {
        if (
            $value < ($here[$next] ?? INF)
            && $value + $lowHere[$slotOf[$next]] <= $limit
        ) {
            $here[$next] = $value;
            $backHere[$next] = [$index, $state];
        }
    }

    private static function state(
        int $separator,
        int $last,
        int $flagA,
        int $flagB,
    ): int {
        return (
            ((((($separator * self::LAST_KINDS) + $last) * 3) + $flagA) * 2)
                + $flagB
        );
    }
}
