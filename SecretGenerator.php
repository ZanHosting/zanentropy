<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use InvalidArgumentException;
use RuntimeException;
use ZanHosting\ZanEntropy\_dto\GeneratedSecret;
use ZanHosting\ZanEntropy\_dto\PassphraseSize;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\CharacterSet;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\SecretKind;
use ZanHosting\ZanEntropy\_interface\UniformIntegerSource;
use function ceil;
use function count;
use function implode;
use function max;
use function strlen;
use function strtoupper;
use function ucfirst;

/**
 * Generates random passwords and passphrases with exact entropy calculated
 * from their recipe: every choice is drawn uniformly, and the option count for
 * each draw depends only on the recipe (never on prior draws), so every output
 * is equally likely with entropy log2(output count). Recipe settings (length,
 * word count, number, capitalization) are public and add no entropy.
 *
 * @internal
 */
final class SecretGenerator
{
    /**
     * Extra entropy added above the target gate for generated passwords.
     * The estimator scores 1 in 100 random passwords 4–7 bits below exact
     * entropy and 1 in 1,000 roughly 9–11 bits below (chance words, walks,
     * dates, or leaked passwords), so a 6-bit margin (~1 character) leaves
     * fewer than 1 in 200 below the gate on the first draw.
     */
    public const float RANDOM_PASSWORD_MARGIN_BITS = 6.0;

    /**
     * Extra entropy added above the target gate for generated passphrases and
     * word-count advice (`StrengthJudge`), keeping both recommendations aligned.
     * Most recipe passphrases score 1.0–1.6 bits above their exact entropy,
     * though humans following advice by hand do not redraw on rejection like
     * `generateFor()`. Two bits move ZanAuth's "good" tier from two words with a
     * number (0.7 bits above the gate, 2.2% rejection rate) to three words,
     * without changing other levels. Note: about 1 in 150 random word pairs
     * form a common phrase, which the estimator rightly scores lower.
     */
    public const float PASSPHRASE_MARGIN_BITS = 2.0;
    /** Maximum redraw attempts before giving up (never hit in our checks). */
    private const int MOST_DRAWS = 64;
    private const int LONGEST_RANDOM_PASSWORD = 1024;

    /**
     * Randomness source: always the OS CSPRNG. Callers cannot inject a custom
     * source, preventing predictable output; internal test scripts swap it via
     * reflection to enumerate a recipe's outputs.
     */
    private UniformIntegerSource $randomness;

    public function __construct()
    {
        $this->randomness = new SecureUniformIntegers();
    }

    /**
     * Generates a random password of `$length` characters drawn uniformly from `$characterSet`.
     */
    public function randomPassword(
        CharacterSet $characterSet,
        int $length,
    ): GeneratedSecret {
        if ($length < 1 || $length > self::LONGEST_RANDOM_PASSWORD) {
            throw new InvalidArgumentException(
                message: 'a random password has 1 to '
                    . self::LONGEST_RANDOM_PASSWORD
                    . ' characters',
            );
        }
        $characters = $characterSet->characters();
        $choices = strlen(string: $characters);
        $text = '';
        for ($index = 0; $index < $length; $index++) {
            $text .= $characters[$this->randomness->below(count: $choices)];
        }
        return new GeneratedSecret(
            text: $text,
            exactBits: $length * $characterSet->bitsPerCharacter(),
            kind: SecretKind::RANDOM_PASSWORD,
            characterSet: $characterSet,
            length: $length,
        );
    }

    /** Returns the fewest characters from `$characterSet` needed to reach at least `$bits` of entropy. */
    public static function randomPasswordLength(
        CharacterSet $characterSet,
        float $bits,
    ): int {
        return max(1, (int)ceil(num: ($bits / $characterSet->bitsPerCharacter()) - 1e-9));
    }

    /**
     * Generates a passphrase of `$words` words from the passphrase list, joined
     * by one of the recipe's separators, optionally adding a number from 0 to 99
     * to one word when `$withNumber` is true.
     */
    public function passphrase(
        int $words,
        bool $withNumber = false,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
    ): GeneratedSecret {
        if (
            $words < ZanEntropy::FEWEST_PASSPHRASE_WORDS
            || $words > ZanEntropy::MOST_PASSPHRASE_WORDS
        ) {
            throw new InvalidArgumentException(
                message: 'a passphrase has '
                    . ZanEntropy::FEWEST_PASSPHRASE_WORDS
                    . ' to '
                    . ZanEntropy::MOST_PASSPHRASE_WORDS
                    . ' words',
            );
        }
        $list = PassphraseWordFile::open();
        try {
            $picked = [];
            for ($index = 0; $index < $words; $index++) {
                $picked[] = $list->word(
                    index: $this->randomness->below(
                        count: $list->words,
                    ),
                );
            }
            $listSize = $list->words;
        } finally {
            $list->close();
        }
        $separator = PassphraseRecipe::SEPARATORS[$this->randomness->below(
            count: count(value: PassphraseRecipe::SEPARATORS),
        )];
        $numberAt = -1;
        $number = 0;
        if ($withNumber) {
            $numberAt = $this->randomness->below(count: $words);
            $number = $this->randomness->below(
                count: PassphraseRecipe::NUMBER_VALUES,
            );
        }
        foreach ($picked as $index => $word) {
            $word = match ($capitals) {
                PassphraseCapitals::NONE => $word,
                PassphraseCapitals::FIRST_WORD => $index === 0
                    ? ucfirst(
                        string: $word,
                    )
                    : $word,
                PassphraseCapitals::EACH_WORD => ucfirst(string: $word),
                PassphraseCapitals::ALL_LETTERS => strtoupper(string: $word),
            };
            $picked[$index] = $index === $numberAt ? $word . $number : $word;
        }
        return new GeneratedSecret(
            text: implode(separator: $separator, array: $picked),
            exactBits: PassphraseRecipe::bits(
                listSize: $listSize,
                words: $words,
                withNumber: $withNumber,
            ),
            kind: SecretKind::PASSPHRASE,
            words: $words,
            withNumber: $withNumber,
            capitals: $capitals,
            wordListSize: $listSize,
        );
    }

    /**
     * Returns the smallest passphrase recipe reaching at least `$bits`: fewest
     * words, and no number unless needed at that word count. Setting
     * `$withNumber` to true or false forces the choice; null picks automatically.
     */
    public static function passphraseSize(
        float $bits,
        ?bool $withNumber = null,
        ?int $listSize = null,
    ): PassphraseSize {
        $listSize ??= PassphraseWordFile::count();
        for ($words = ZanEntropy::FEWEST_PASSPHRASE_WORDS; $words <= ZanEntropy::MOST_PASSPHRASE_WORDS; $words++) {
            foreach ($withNumber === null ? [false, true] : [$withNumber] as $number) {
                $exact = PassphraseRecipe::bits(
                    listSize: $listSize,
                    words: $words,
                    withNumber: $number,
                );
                if ($exact >= $bits - 1e-9) {
                    return new PassphraseSize(
                        words: $words,
                        withNumber: $number,
                        exactBits: $exact,
                    );
                }
            }
        }
        throw new InvalidArgumentException(
            message: 'no passphrase of up to '
                . ZanEntropy::MOST_PASSPHRASE_WORDS
                . " words gives {$bits} bits",
        );
    }

    /** Returns exact entropy bits for the largest recipe passphrase (ten words plus a number). */
    public static function largestPassphraseBits(?int $listSize = null): float
    {
        return PassphraseRecipe::bits(
            listSize: $listSize ?? PassphraseWordFile::count(),
            words: ZanEntropy::MOST_PASSPHRASE_WORDS,
            withNumber: true,
        );
    }

    /**
     * Generates a secret for `$requirement` using the smallest recipe that meets
     * its gate (including the margin above), measures it, and redraws in the rare
     * case it scores below the gate so returned secrets always pass. Redrawing
     * excludes a fraction f of recipe outputs, reducing entropy by
     * log2(1 / (1 - f)); our checks show f < 1/200 (under 0.01 bits).
     */
    public function generateFor(
        StrengthRequirement $requirement,
        StrengthMeasure $measure,
        SecretKind $kind = SecretKind::PASSPHRASE,
        CharacterSet $characterSet = CharacterSet::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
        ?bool $withNumber = null,
    ): GeneratedSecret {
        $required = StrengthJudge::bitsRequired(requirement: $requirement);
        $size = $kind === SecretKind::PASSPHRASE
            ? self::passphraseSize(
                bits: $required + self::PASSPHRASE_MARGIN_BITS,
                withNumber: $withNumber,
            ) : null;
        $length = self::randomPasswordLength(
            characterSet: $characterSet,
            bits: $required + self::RANDOM_PASSWORD_MARGIN_BITS,
        );
        for ($draw = 1; $draw <= self::MOST_DRAWS; $draw++) {
            $secret = $size !== null
                ? $this->passphrase(
                    words: $size->words,
                    withNumber: $size->withNumber,
                    capitals: $capitals,
                ) : $this->randomPassword(characterSet: $characterSet, length: $length);
            $measured = $measure->measure(text: $secret->text)->bits;
            if ($measured >= $required) {
                return $secret->measuredAt(bits: $measured, draws: $draw);
            }
        }
        throw new RuntimeException(
            message: 'ZanEntropy made no secret the measure passed in '
                . self::MOST_DRAWS
                . ' draws',
        );
    }
}
