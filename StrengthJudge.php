<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\GateThreshold;
use ZanHosting\ZanEntropy\_dto\StrengthAdviceItem;
use ZanHosting\ZanEntropy\_dto\StrengthJudgment;
use ZanHosting\ZanEntropy\_dto\StrengthMeasurement;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\CharacterSet;
use ZanHosting\ZanEntropy\_enum\DescriptionFamily;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use ZanHosting\ZanEntropy\_enum\StrengthAdvice;
use ZanHosting\ZanEntropy\_enum\StrengthGate;
use function array_values;
use function ceil;
use function count;
use function log;
use function max;
use function min;

/**
 * Evaluates a string's entropy against a target use case. Strength gates are
 * defined in expected crack time; the storage scheme and attacker profile
 * produce a guess rate that converts each time threshold into bits:
 * log2(2 * rate * seconds), since expected time is half the keyspace.
 *
 * @internal
 */
final class StrengthJudge
{
    /** Default per-character entropy assumed when the trailing piece does not specify one, and the cap used in character-count advice. */
    private const float DEFAULT_CHARACTER_BITS = 5.0;

    /** Returns guesses per second for the requirement: caller override if set, otherwise attacker rate against storage. */
    public static function guessesPerSecond(StrengthRequirement $requirement): float
    {
        return (
            $requirement->guessesPerSecond
                ?? GuessRateCalculator::rate(
                    storage: $requirement->storage,
                    attacker: $requirement->attacker,
                )->guessesPerSecond
        );
    }

    /** Returns the bits required to resist `$guessesPerSecond` for `$seconds` expected time. */
    public static function bitsToHold(
        float $seconds,
        float $guessesPerSecond,
    ): float {
        // Sum logarithms so even the largest finite float rate produces a finite result.
        return $seconds <= 0
            ? 0.0
            : 1.0
            + log(num: $guessesPerSecond, base: 2)
            + log(
                num: $seconds,
                base: 2,
            );
    }

    /** Returns expected seconds before guessing `$bits` at `$guessesPerSecond`, or INF if it overflows float. */
    public static function secondsToGuess(
        float $bits,
        float $guessesPerSecond,
    ): float {
        return (2 ** ($bits - 1)) / $guessesPerSecond;
    }

    /** Returns the bit threshold where the requirement's gate begins. */
    public static function bitsRequired(StrengthRequirement $requirement): float
    {
        return self::bitsToHold(
            seconds: $requirement->gate->minimumSeconds(),
            guessesPerSecond: self::guessesPerSecond(requirement: $requirement),
        );
    }

    /**
     * Returns the bit threshold for each strength gate under the given storage
     * scheme and attacker profile.
     *
     * @return list<GateThreshold>
     */
    public static function gateThresholds(StrengthRequirement $requirement): array
    {
        $rate = self::guessesPerSecond(requirement: $requirement);
        $thresholds = [];
        foreach (StrengthGate::cases() as $gate) {
            $thresholds[] = new GateThreshold(
                gate: $gate,
                fromBits: self::bitsToHold(
                    seconds: $gate->minimumSeconds(),
                    guessesPerSecond: $rate,
                ),
            );
        }
        return $thresholds;
    }

    /**
     * Evaluates a measured string against a requirement, returning its gate,
     * expected crack time, pass/fail status, and user advice (verdict first).
     */
    public static function judge(
        #[SensitiveParameter] StrengthMeasurement $measurement,
        StrengthRequirement $requirement,
    ): StrengthJudgment {
        $rate = self::guessesPerSecond(requirement: $requirement);
        $required = self::bitsToHold(
            seconds: $requirement->gate->minimumSeconds(),
            guessesPerSecond: $rate,
        );
        $seconds = self::secondsToGuess(
            bits: $measurement->bits,
            guessesPerSecond: $rate,
        );
        $meets = $measurement->bits >= $required;
        $verdict = new StrengthAdviceItem(
            advice: $meets
                ? StrengthAdvice::STRONG_ENOUGH
                : StrengthAdvice::NOT_STRONG_ENOUGH,
        );
        return new StrengthJudgment(
            gate: StrengthGate::holding(
                seconds: $seconds,
            ),
            meetsRequirement: $meets,
            bitsRequired: $required,
            guessesPerSecond: $rate,
            advice: $meets
                ? [$verdict]
                : [
                    $verdict,
                    ...self::advice(
                        measurement: $measurement,
                        bitsRequired: $required,
                    ),
                ],
            knownPasswords: $measurement->knownPasswords,
        );
    }

    /**
     * Builds advice for a weak string: identifies weakness categories from its
     * pieces and recommends a fix (more words for recipe passphrases, more
     * characters for random passwords, or randomly chosen words otherwise via
     * `randomWordsOrCharacters()`). Emits each advice category at most once and
     * never reveals positions, so users see why the string is weak without
     * leaking searchable details. Strong strings receive only the pass verdict.
     *
     * @return list<StrengthAdviceItem>
     */
    private static function advice(
        #[SensitiveParameter] StrengthMeasurement $measurement,
        float $bitsRequired,
    ): array {
        $missing = $bitsRequired - $measurement->bits;
        $pieces = $measurement->pieces;
        if ($measurement->family === DescriptionFamily::PASSPHRASE_RECIPE) {
            $listSize = ($pieces[0] ?? null)?->passphraseListSize
                ?: PassphraseWordFile::count();
            return [
                new StrengthAdviceItem(
                    advice: StrengthAdvice::ADD_WORDS,
                    count: (int)ceil(
                        num: ($missing + SecretGenerator::PASSPHRASE_MARGIN_BITS)
                            / log(num: $listSize, base: 2),
                    ),
                ),
            ];
        }
        $items = [];
        $onlyCharacters = $pieces !== [];
        foreach ($pieces as $piece) {
            $about = static fn(StrengthAdvice $advice): StrengthAdviceItem => new StrengthAdviceItem(advice: $advice);
            if ($piece->kind === PieceKind::KNOWN_PASSWORD) {
                $items[] = $about(
                    count(value: $pieces) === 1
                        ? StrengthAdvice::KNOWN_PASSWORD
                        : StrengthAdvice::CONTAINS_KNOWN_PASSWORD,
                );
            }
            if ($piece->isAmongCommonestWords) {
                $items[] = $about(StrengthAdvice::VERY_COMMON_WORD);
            }
            if ($piece->kind === PieceKind::CONTEXT_WORD) {
                $items[] = $about(StrengthAdvice::CONTAINS_PERSONAL_WORD);
            }
            if ($piece->lookAlikes > 0) {
                $items[] = $about(StrengthAdvice::LOOK_ALIKES_ADD_LITTLE);
            }
            if (
                $piece->capitals === CapitalPattern::FIRST_LETTER
                || $piece->capitals === CapitalPattern::ALL_LETTERS
            ) {
                $items[] = $about(StrengthAdvice::CAPITALS_ADD_LITTLE);
            }
            if ($piece->reversed) {
                $items[] = $about(StrengthAdvice::REVERSED_WORD_ADDS_LITTLE);
            }
            if ($piece->slip !== null) {
                $items[] = $about(StrengthAdvice::MISSPELLING_ADDS_LITTLE);
            }
            $advice = match ($piece->kind) {
                PieceKind::YEAR, PieceKind::DATE => StrengthAdvice::DATES_ARE_GUESSED,
                PieceKind::KEYBOARD_WALK => StrengthAdvice::KEYBOARD_PATTERN,
                PieceKind::REPEAT => StrengthAdvice::REPEATS_ADD_LITTLE,
                PieceKind::SEQUENCE, PieceKind::COUNTING => StrengthAdvice::SEQUENCE,
                PieceKind::WORD_SEQUENCE, PieceKind::WORD_WITH_AFFIX => StrengthAdvice::COMMON_PHRASE,
                default => null,
            };
            if ($advice !== null) {
                $items[] = $about($advice);
            }
            if (
                $piece->kind !== PieceKind::CHARACTERS
                && $piece->kind !== PieceKind::SYMBOL
            ) {
                $onlyCharacters = false;
            }
        }
        if ($onlyCharacters) {
            $last = $pieces[count(value: $pieces) - 1];
            // Cap at the default so the recommendation holds regardless of which random characters the user adds (e.g., Latin characters added after CJK characters priced near 7.7 bits each, which would otherwise fall short).
            $perCharacter = min(
                max(
                    1.0,
                    $last->kind === PieceKind::CHARACTERS
                        ? $last->bits
                        / $last->length
                        : self::DEFAULT_CHARACTER_BITS,
                ),
                self::DEFAULT_CHARACTER_BITS,
            );
            // Random characters occasionally score a few bits below exact entropy, so include the generator's safety margin.
            $items[] = new StrengthAdviceItem(
                advice: StrengthAdvice::ADD_RANDOM_CHARACTERS,
                count: (int)ceil(
                    num: ($missing + SecretGenerator::RANDOM_PASSWORD_MARGIN_BITS)
                        / $perCharacter,
                ),
            );
        } else {
            $items[] = self::randomWordsOrCharacters(
                bitsRequired: $bitsRequired,
                wordsSeen: $measurement->wordsSeen,
                mostWordsRead: $measurement->mostWordsRead,
            );
        }
        $unique = [];
        foreach ($items as $item) {
            $unique[$item->advice->name] ??= $item;
        }
        return array_values(array: $unique);
    }

    /**
     * Chooses advice for a user-composed string that is not purely random
     * characters, sized to meet the requirement's gate plus the safety margin.
     * If the user already typed at least as many visible words as the generator
     * needs without a number (`$wordsSeen`), recommend that same number picked
     * randomly. Otherwise recommend the generator's smallest passphrase (adding
     * a number when needed), never using fewer words than any reading found
     * (`$mostWordsRead`). If no passphrase up to ten words suffices, recommend
     * a random password.
     */
    private static function randomWordsOrCharacters(
        float $bitsRequired,
        int $wordsSeen,
        int $mostWordsRead,
    ): StrengthAdviceItem {
        $bits = $bitsRequired + SecretGenerator::PASSPHRASE_MARGIN_BITS;
        $passphraseIsEnough = $bits <= SecretGenerator::largestPassphraseBits();
        if (!$passphraseIsEnough) {
            return new StrengthAdviceItem(
                advice: StrengthAdvice::USE_GENERATED_PASSWORD,
                count: SecretGenerator::randomPasswordLength(
                    characterSet: CharacterSet::LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64,
                    bits: $bitsRequired
                        + SecretGenerator::RANDOM_PASSWORD_MARGIN_BITS,
                ),
            );
        }
        // Ten random words without a number only fall short where ten plus a number just pass; eleven random words then pass because a word adds more entropy than the number.
        $wordsNeededAlone = $bits <= PassphraseRecipe::bits(
            listSize: PassphraseWordFile::count(),
            words: ZanEntropy::MOST_PASSPHRASE_WORDS,
            withNumber: false,
        )
            ? SecretGenerator::passphraseSize(bits: $bits, withNumber: false)->words
            : ZanEntropy::MOST_PASSPHRASE_WORDS + 1;
        $sawEnoughWords =
            $wordsSeen >= ZanEntropy::FEWEST_PASSPHRASE_WORDS
            && $wordsSeen >= $wordsNeededAlone;
        if ($sawEnoughWords) {
            return new StrengthAdviceItem(
                advice: StrengthAdvice::CHOOSE_WORDS_AT_RANDOM,
            );
        }
        $size = SecretGenerator::passphraseSize(bits: $bits);
        $words = max($size->words, $mostWordsRead);
        $needsNumber = $size->withNumber && $words === $size->words;
        return new StrengthAdviceItem(
            advice: $needsNumber
                ? StrengthAdvice::USE_GENERATED_PASSPHRASE_WITH_NUMBER
                : StrengthAdvice::USE_GENERATED_PASSPHRASE,
            count: $words,
        );
    }
}
