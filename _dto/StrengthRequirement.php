<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use InvalidArgumentException;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\StrengthGate;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;
use function is_finite;

/**
 * What a use asks of a string: how the secret is stored, who attacks it,
 * and the gate it must reach. The storage and the attacker give a rate of
 * guesses, and the rate turns the gate's time into bits.
 */
final readonly class StrengthRequirement
{
    /**
     * @param ?PasswordStorage $storage How the secret is stored; it may be null when the attacker guesses through a sign-in page, where the storage does not matter.
     * @param Attacker $attacker Who guesses.
     * @param StrengthGate $gate The gate a string must reach.
     * @param ?float $guessesPerSecond The caller's own rate, which replaces the attacker's: a finite number above 0; null to use the attacker's.
     */
    public function __construct(
        public ?PasswordStorage $storage,
        public Attacker $attacker,
        public StrengthGate $gate = StrengthGate::DECENT,
        public ?float $guessesPerSecond = null,
    ) {
        // NAN fails every comparison, so it is caught by asking for what is valid rather than what is not.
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
