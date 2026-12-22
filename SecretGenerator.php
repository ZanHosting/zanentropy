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
 * Makes random passwords and passphrases, each priced exactly by its
 * recipe: every choice is one even draw, and how many options each draw
 * has follows from the recipe alone, never from an earlier draw, so every
 * secret a recipe makes is equally likely and its bits are log2 of how
 * many it can make. The caller's settings (the length, the words, the
 * number, the capitals) are public and add nothing.
 */
final class SecretGenerator
{
    /**
     * What a secret made for a requirement adds over the gate's bits. The
     * measure reads 1 random password in 100 four to seven bits under its
     * exact bits, and 1 in 1,000 about nine to eleven under (a run that
     * reads as a word, a walk, a date or a leaked password), so six bits,
     * about one character, leaves fewer than 1 in 200 under the gate at
     * the first draw.
     */
    public const float RANDOM_PASSWORD_MARGIN_BITS = 6.0;

    /**
     * What a passphrase made for a requirement, and the written advice
     * for words (StrengthJudge), add over the gate's bits, so the advice
     * and a passphrase made for the same gate name the same size. The
     * measure reads most passphrases of the recipe 1.0 to 1.6 bits over
     * their exact bits, but a person following the advice by hand does
     * not draw again as madeFor() does. Two bits move ZanAuth's good from two
     * words with a number (0.7 bits over the gate, 2.2% of random draws
     * refused) to three words, and change no other size at its levels.
     * What a margin cannot remove: about 1 in 150 pairs of random words
     * make a common phrase, which the measure rightly prices low.
     */
    public const float PASSPHRASE_MARGIN_BITS = 2.0;
    /** Draws before giving up on a secret the measure passes (never reached in the checks). */
    private const int MOST_DRAWS = 64;
    private const int LONGEST_RANDOM_PASSWORD = 1024;

    /**
     * Where the draws come from: always the operating system's secure
     * source. No caller can hand in another, so no caller can make the
     * generator predictable; the package's own scratch checks swap it by
     * reflection to walk a recipe's every output.
     */
    private UniformIntegerSource $randomness;

    public function __construct()
    {
        $this->randomness = new SecureUniformIntegers();
    }

    /** A random password of `$length` characters from `$set`. */
    public function randomPassword(
        CharacterSet $set,
        int $length,
    ): GeneratedSecret {
        if ($length < 1 || $length > self::LONGEST_RANDOM_PASSWORD) {
            throw new InvalidArgumentException(
                message: 'a random password has 1 to '
                    . self::LONGEST_RANDOM_PASSWORD
                    . ' characters',
            );
        }
        $characters = $set->characters();
        $choices = strlen(string: $characters);
        $text = '';
        for ($index = 0; $index < $length; $index++) {
            $text .= $characters[$this->randomness->below(count: $choices)];
        }
        return new GeneratedSecret(
            text: $text,
            exactBits: $length * $set->bitsPerCharacter(),
            kind: SecretKind::RANDOM_PASSWORD,
            characterSet: $set,
            length: $length,
        );
    }

    /** The fewest characters of `$set` that give at least `$bits`. */
    public static function randomPasswordLength(
        CharacterSet $set,
        float $bits,
    ): int {
        return max(1, (int)ceil(num: ($bits / $set->bitsPerCharacter()) - 1e-9));
    }

    /**
     * A passphrase of `$words` words from the passphrase list, joined by
     * one of the recipe's separators, with a number from 0 to 99 on one of
     * them when `$withNumber`.
     */
    public function passphrase(
        int $words,
        bool $withNumber = false,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
    ): GeneratedSecret {
        if (
            $words < PassphraseRecipe::FEWEST_WORDS
            || $words > PassphraseRecipe::MOST_WORDS
        ) {
            throw new InvalidArgumentException(
                message: 'a passphrase has '
                    . PassphraseRecipe::FEWEST_WORDS
                    . ' to '
                    . PassphraseRecipe::MOST_WORDS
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
     * The smallest passphrase with at least `$bits`: the fewest words and,
     * at that many, no number unless it is needed. `$withNumber` true or
     * false fixes the number; null lets the size choose.
     */
    public static function passphraseSize(
        float $bits,
        ?bool $withNumber = null,
        ?int $listSize = null,
    ): PassphraseSize {
        $listSize ??= PassphraseWordFile::count();
        for ($words = PassphraseRecipe::FEWEST_WORDS; $words <= PassphraseRecipe::MOST_WORDS; $words++) {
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
                . PassphraseRecipe::MOST_WORDS
                . " words gives {$bits} bits",
        );
    }

    /** The exact bits of the largest passphrase the recipe makes: ten words and a number. */
    public static function largestPassphraseBits(?int $listSize = null): float
    {
        return PassphraseRecipe::bits(
            listSize: $listSize ?? PassphraseWordFile::count(),
            words: PassphraseRecipe::MOST_WORDS,
            withNumber: true,
        );
    }

    /**
     * A secret made for `$requirement` by the smallest recipe that reaches
     * its gate (with the margin above), measured, and drawn again in the
     * rare case the measure reads it under the gate, so that what is made
     * for a gate always passes it. Drawing again leaves a share f of the
     * recipe's secrets out, which lowers its bits by log2(1 / (1 - f));
     * the checks show f under 1 in 200, under 0.01 bits.
     */
    public function madeFor(
        StrengthRequirement $requirement,
        StrengthMeasure $measure,
        SecretKind $kind = SecretKind::PASSPHRASE,
        CharacterSet $set = CharacterSet::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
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
            set: $set,
            bits: $required + self::RANDOM_PASSWORD_MARGIN_BITS,
        );
        for ($draw = 1; $draw <= self::MOST_DRAWS; $draw++) {
            $secret = $size !== null
                ? $this->passphrase(
                    words: $size->words,
                    withNumber: $size->withNumber,
                    capitals: $capitals,
                ) : $this->randomPassword(set: $set, length: $length);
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
