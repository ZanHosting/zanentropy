<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_dto\MeasuredPiece;
use ZanHosting\ZanEntropy\_dto\StrengthMeasurement;
use ZanHosting\ZanEntropy\_enum\DescriptionFamily;
use ZanHosting\ZanEntropy\_enum\PieceCombination;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function array_keys;
use function array_map;
use function count;
use function implode;
use function max;
use function mb_strlen;
use function mb_strtolower;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_split;
use function round;
use function strval;
use function trim;

/**
 * Estimates how hard a string is to guess and why. A string is only as strong
 * as the cheapest attacker description across human composition patterns and
 * the generator's password and passphrase recipes, and the winning pieces
 * explain why. Nothing about the input string is retained after measurement.
 *
 * @internal
 */
final readonly class StrengthMeasure
{
    /**
     * Maximum prefix length measured. Longer strings are scored on their first
     * 128 characters only, or on fewer when those hold very many accents: a prefix is never harder to guess than the full
     * string, so this never overestimates strength while keeping work bounded.
     * 128 characters is roughly twenty words.
     */
    public const int LONGEST_MEASURED = 128;
    /** Attackers split effort evenly between the generator recipe and human-composed strings (+1 bit). */
    private const float FAMILY_BITS = 1.0;
    /** Minimum length of caller-supplied context words considered during matching. */
    private const int SHORTEST_CONTEXT_WORD = 3;

    /**
     * @param string $knownPasswordFile Path to the leaked-password file (bundled top million, or a larger file in the same format).
     */
    public function __construct(
        private string $knownPasswordFile = KnownPasswordFile::FILE,
    ) {}

    /**
     * Measures the strength of `$text` and returns its explaining pieces.
     * `$contextWords` are words an attacker targeting this site tries first
     * (site name, user name, email/address parts); each costs log2 of the
     * context word count.
     *
     * @param list<string> $contextWords
     */
    public function measure(
        #[SensitiveParameter] string $text,
        #[SensitiveParameter] array $contextWords = [],
    ): StrengthMeasurement {
        $words = [];
        foreach ($contextWords as $word) {
            // Only the text's start is measured, so a longer word is looked for by its start.
            $word = mb_strtolower(
                string: implode(
                    separator: '',
                    array: Characters::firstOf(
                        text: trim(string: $word),
                        most: self::LONGEST_MEASURED,
                    ),
                ),
            );
            if (mb_strlen(string: $word) >= self::SHORTEST_CONTEXT_WORD) {
                $words[$word] = true;
            }
        }
        $files = OpenDataFiles::open(
            knownPasswordFile: $this->knownPasswordFile,
        );
        try {
            return self::measured(
                files: $files,
                search: new CheapestDescriptionSearch(
                    files: $files,
                    // PHP turns a key like "12345" into an int, so each is made a string again.
                    contextWords: array_map(callback: strval(...), array: array_keys(array: $words)),
                ),
                text: $text,
            );
        } finally {
            $files->close();
        }
    }

    private static function measured(
        OpenDataFiles $files,
        #[SensitiveParameter] CheapestDescriptionSearch $search,
        #[SensitiveParameter] string $text,
    ): StrengthMeasurement {
        $characters = Characters::firstOf(
            text: $text,
            most: self::LONGEST_MEASURED,
        );
        $source = $files->knownPasswords->source(
            isLargerFile: $files->knownPasswordFileIsLarger,
        );
        if ($characters === []) {
            return new StrengthMeasurement(
                bits: 0.0,
                family: DescriptionFamily::COMPOSED,
                combination: PieceCombination::EMPTY,
                passphraseRecipeBits: null,
                pieces: [],
                knownPasswords: $source,
                measuredCharacters: 0,
                wordsSeen: 0,
                mostWordsRead: 0,
            );
        }
        [$composedBits, $composedPieces, $combination] =
            $search->describe(
                characters: $characters,
            );
        $measured = implode(separator: '', array: $characters);
        $recipe = PassphraseRecipe::read(words: $files->words, text: $measured);
        $recipeIsCheaper = $recipe !== null && $recipe[0] <= $composedBits;
        $wordsSeparated = self::wordsSeparatedIn(text: $measured);
        $recipeWords = $recipe === null
            ? 0
            : self::wordsReadIn(pieces: $recipe[1]);
        return new StrengthMeasurement(
            bits: round(
                num: ($recipeIsCheaper ? $recipe[0] : $composedBits)
                    + self::FAMILY_BITS,
                precision: 2,
            ),
            family: $recipeIsCheaper
                ? DescriptionFamily::PASSPHRASE_RECIPE
                : DescriptionFamily::COMPOSED,
            combination: $recipeIsCheaper
                ? PieceCombination::PASSPHRASE_RECIPE
                : $combination,
            passphraseRecipeBits: $recipe === null
                ? null
                : round(
                    num: $recipe[0] + self::FAMILY_BITS,
                    precision: 2,
                ),
            pieces: array_map(
                callback: MeasuredPiece::of(...),
                array: $recipeIsCheaper ? $recipe[1] : $composedPieces,
            ),
            knownPasswords: $source,
            measuredCharacters: count(value: $characters),
            wordsSeen: self::hasSeparator(text: $measured)
                ? $wordsSeparated
                : max($wordsSeparated, $recipeWords),
            mostWordsRead: max(
                $wordsSeparated,
                self::wordsReadIn(pieces: $composedPieces),
                $recipeWords,
            ),
        );
    }

    /**
     * Counts the words a user sees in `$text`: segments separated by spaces or
     * recipe separators that contain at least two letters. Space-separated
     * phrases count every word; `"m41nt4!n!"` counts one because `"!"` is a
     * recipe separator and `"n"` has only one letter.
     */
    private static function wordsSeparatedIn(#[SensitiveParameter] string $text): int
    {
        $parts = preg_split(
            pattern: '/' . self::separatorClass() . '+/u',
            subject: $text,
        );
        $words = 0;
        foreach ($parts === false ? [] : $parts as $part) {
            if (preg_match_all(pattern: '/\\p{L}/u', subject: $part) >= 2) {
                $words++;
            }
        }
        return $words;
    }

    /** Returns true if `$text` contains a space or any recipe separator. */
    private static function hasSeparator(#[SensitiveParameter] string $text): bool
    {
        return (
            preg_match(
                pattern: '/' . self::separatorClass() . '/u',
                subject: $text,
            ) === 1
        );
    }

    /** Builds a regex character class matching a space or any recipe separator. */
    private static function separatorClass(): string
    {
        return (
            '[\\s'
                . preg_quote(
                    str: implode(separator: '', array: PassphraseRecipe::SEPARATORS),
                    delimiter: '/',
                )
                . ']'
        );
    }

    /**
     * Counts the words identified by a description: one per dictionary word,
     * name, or non-Latin word; the phrase's own word count for multi-word
     * sequences; and one per recipe word (so unseparated passphrases are
     * counted properly).
     *
     * @param list<CandidatePiece> $pieces
     */
    private static function wordsReadIn(#[SensitiveParameter] array $pieces): int
    {
        $words = 0;
        foreach ($pieces as $piece) {
            $words += match ($piece->kind) {
                PieceKind::WORD,
                PieceKind::NAME,
                PieceKind::CONTEXT_WORD,
                PieceKind::WORD_IN_OTHER_SCRIPT,
                PieceKind::PASSPHRASE_WORD,
                    => 1,
                PieceKind::WORD_SEQUENCE, PieceKind::WORD_WITH_AFFIX => max(
                    1,
                    $piece->words,
                ),
                default => 0,
            };
        }
        return $words;
    }
}
