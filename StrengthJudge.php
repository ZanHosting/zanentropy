<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_dto\GateThreshold;
use ZanHosting\ZanEntropy\_dto\StrengthAdviceItem;
use ZanHosting\ZanEntropy\_dto\StrengthJudgement;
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
 * A string's bits against a use. The gates are lines in time and the
 * use's storage and attacker give a rate, which turns each line into
 * bits: a string's expected time is half its guesses at that rate, so a
 * gate starts at log2(2 x rate x seconds) bits.
 */
final class StrengthJudge
{
    /** What a character is taken to cost when the last piece does not say, and the most the advice to add characters counts one at. */
    private const float DEFAULT_CHARACTER_BITS = 5.0;

    /** The guesses a second of the use: the caller's own rate, or its attacker's against its storage. */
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

    /** The bits a string needs to hold `$seconds`, expected, at `$guessesPerSecond`. */
    public static function bitsToHold(
        float $seconds,
        float $guessesPerSecond,
    ): float {
        // Summed as logarithms, so a rate as large as a float holds gives a finite answer.
        return $seconds <= 0
            ? 0.0
            : 1.0
            + log(num: $guessesPerSecond, base: 2)
            + log(
                num: $seconds,
                base: 2,
            );
    }

    /** The expected seconds a string of `$bits` holds at `$guessesPerSecond`; infinite for a string too strong for a float to count. */
    public static function secondsToGuess(
        float $bits,
        float $guessesPerSecond,
    ): float {
        return (2 ** ($bits - 1)) / $guessesPerSecond;
    }

    /** The bits where the use's gate starts. */
    public static function bitsRequired(StrengthRequirement $requirement): float
    {
        return self::bitsToHold(
            seconds: $requirement->gate->fromSeconds(),
            guessesPerSecond: self::guessesPerSecond(requirement: $requirement),
        );
    }

    /**
     * Where each gate starts for the use's storage and attacker.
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
                    seconds: $gate->fromSeconds(),
                    guessesPerSecond: $rate,
                ),
            );
        }
        return $thresholds;
    }

    /**
     * A measured string against a use: its gate, the time it holds,
     * whether it meets the use's gate, and the advice, the verdict first.
     */
    public static function judge(
        StrengthMeasurement $measurement,
        StrengthRequirement $requirement,
    ): StrengthJudgement {
        $rate = self::guessesPerSecond(requirement: $requirement);
        $required = self::bitsToHold(
            seconds: $requirement->gate->fromSeconds(),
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
        return new StrengthJudgement(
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
     * For a string that falls short: what makes it weak, from its pieces,
     * and what would help: more words for one of the recipe's
     * passphrases, more characters for random characters, otherwise
     * words picked at random (randomWordsOrCharacters()). One item for each kind of
     * advice, however many pieces it is about, and none says where: the
     * person who typed the string sees which kind of weakness it has, and
     * nobody else learns more. A string that is strong enough is told only
     * that, since a note that it is weak would contradict it.
     *
     * @return list<StrengthAdviceItem>
     */
    private static function advice(
        StrengthMeasurement $measurement,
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
            // Capped at the default, so the count holds whatever random characters the person adds; Latin ones added to CJK characters, priced at about 7.7 bits each, would otherwise fall short.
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
            // Random characters are read a few bits under their exact bits now and then, so the advice adds the generator's margin for them.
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
     * What would help a string a person made up that is not only random
     * characters, sized for the use's gate with the advice's margin. When
     * the person can see they typed at least as many words as the
     * generator needs without a number (`$wordsSeen`), the same number
     * picked at random would pass, so that is what it says. Otherwise the
     * generator's smallest passphrase, with its number when it needs one,
     * and never fewer words than any reading of the string finds
     * (`$mostWordsRead`): as many words as that and no number then pass,
     * since that is at least the words needed without a number. Where no
     * passphrase of up to ten words is enough, a random password.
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
                    set: CharacterSet::LETTERS_DIGITS_AND_EIGHT_SYMBOLS_64,
                    bits: $bitsRequired
                        + SecretGenerator::RANDOM_PASSWORD_MARGIN_BITS,
                ),
            );
        }
        // Ten words picked at random and no number fall short only where ten and a number just pass; eleven, with more bits a word than the number gives, then pass.
        $wordsNeededAlone = $bits <= PassphraseRecipe::bits(
            listSize: PassphraseWordFile::count(),
            words: PassphraseRecipe::MOST_WORDS,
            withNumber: false,
        )
            ? SecretGenerator::passphraseSize(bits: $bits, withNumber: false)->words
            : PassphraseRecipe::MOST_WORDS + 1;
        $sawEnoughWords =
            $wordsSeen >= PassphraseRecipe::FEWEST_WORDS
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
