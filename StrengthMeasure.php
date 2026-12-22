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
use function array_slice;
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
use function trim;

/**
 * How hard a string is to guess, and why. A string is as strong as the
 * cheapest description of it an attacker could try: the measure finds the
 * cheapest it can among the pieces people build strings from and the
 * generator's own recipe, and its pieces are the reasons. Nothing about a
 * string is kept after it is measured.
 */
final readonly class StrengthMeasure
{
    /**
     * The longest stretch measured. A longer string is measured on its
     * first this many characters and given their bits: the start of a
     * string is never harder to guess than the whole, so this never rates
     * a string stronger than it is, and the work is bounded whatever the
     * caller allows. 128 characters is about twenty words.
     */
    public const int LONGEST_MEASURED = 128;
    /** The attacker does not know whether a string came from the recipe or from a person, so each gets half the effort. */
    private const float FAMILY_BITS = 1.0;
    /** The shortest word of the caller's that is looked for. */
    private const int SHORTEST_CONTEXT_WORD = 3;

    /**
     * @param string $knownPasswordFile The leaked passwords to look in: the package's top million, or a larger file of the same format.
     */
    public function __construct(
        private string $knownPasswordFile = KnownPasswordFile::FILE,
    ) {}

    /**
     * The strength of `$text` and its pieces. `$contextWords` are words an
     * attacker of this site tries first: the site's name, the person's
     * name, the parts of their address; each costs log2 of how many there
     * are.
     *
     * @param list<string> $contextWords
     */
    public function measure(
        #[SensitiveParameter] string $text,
        #[SensitiveParameter] array $contextWords = [],
    ): StrengthMeasurement {
        $words = [];
        foreach ($contextWords as $word) {
            $word = mb_strtolower(string: trim(string: $word));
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
                    contextWords: array_keys(array: $words),
                ),
                text: $text,
            );
        } finally {
            $files->close();
        }
    }

    private static function measured(
        OpenDataFiles $files,
        CheapestDescriptionSearch $search,
        string $text,
    ): StrengthMeasurement {
        $all = Characters::of(text: $text);
        $characters = array_slice(
            array: $all,
            offset: 0,
            length: self::LONGEST_MEASURED,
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
                characters: 0,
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
            characters: count(value: $all),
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
     * The words a person sees in `$text`: the parts between spaces and the
     * recipe's separators that have two letters or more. A phrase typed
     * with spaces counts every word. "m41nt4!n!" counts one, because "!"
     * is one of the recipe's separators and "n" has only one letter.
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

    /** Whether `$text` has a space or one of the recipe's separators anywhere in it. */
    private static function hasSeparator(#[SensitiveParameter] string $text): bool
    {
        return (
            preg_match(
                pattern: '/' . self::separatorClass() . '/u',
                subject: $text,
            ) === 1
        );
    }

    /** A regular expression class of a space or one of the recipe's separators. */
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
     * The words a description reads: one for each word, name or word of
     * another script, the phrase's own count for words people put
     * together, and one for each of the recipe's words, which finds the
     * words of a phrase typed with nothing between them.
     *
     * @param list<CandidatePiece> $pieces
     */
    private static function wordsReadIn(array $pieces): int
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
