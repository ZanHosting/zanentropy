<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\StrengthGate;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;
use function is_finite;

/**
 * Strength requirement for a given use case: how the secret is stored, the
 * attacker model, and the target gate. Storage and attacker determine the
 * guess rate, which converts the gate's time threshold into bits.
 */
final readonly class StrengthRequirement
{
    /**
     * @param ?PasswordStorage $storage How the secret is stored (may be null for online sign-in rate limiting, where storage does not apply).
     * @param Attacker $attacker Attacker model.
     * @param StrengthGate $gate Minimum gate the secret must reach.
     * @param ?float $guessesPerSecond Optional finite positive override replacing the attacker model's rate; null uses the model default.
     */
    public function __construct(
        public ?PasswordStorage $storage,
        public Attacker $attacker,
        public StrengthGate $gate = StrengthGate::DECENT,
        public ?float $guessesPerSecond = null,
    ) {
        // Check for valid values rather than invalid ones so NaN is rejected (all comparisons with NaN are false).
        $isValidRate =
            $guessesPerSecond === null
            || (
                is_finite(
                    num: $guessesPerSecond,
                )
                && $guessesPerSecond > 0
            );
        if (!$isValidRate) {
            throw new InvalidArgumentException(
                message: 'a rate of guesses is a finite number above 0',
            );
        }
        if (
            $guessesPerSecond === null
            && $storage === null
            && !$attacker->guessesThroughSignIn()
        ) {
            throw new InvalidArgumentException(
                message: "the attacker {$attacker->value} guesses at a stolen table, so the storage is needed",
            );
        }
    }
}
