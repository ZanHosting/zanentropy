<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use InvalidArgumentException;
use LogicException;
use RuntimeException;
use ZanHosting\ZanEntropy\_dto\Argon2idStorage;
use ZanHosting\ZanEntropy\_dto\AttackFigure;
use ZanHosting\ZanEntropy\_dto\BcryptStorage;
use ZanHosting\ZanEntropy\_dto\FastHashStorage;
use ZanHosting\ZanEntropy\_dto\GuessRate;
use ZanHosting\ZanEntropy\_dto\Pbkdf2Sha256Storage;
use ZanHosting\ZanEntropy\_dto\ScryptStorage;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\GuessRateMethod;
use ZanHosting\ZanEntropy\_interface\PasswordStorage;

/**
 * How many guesses a second an attacker makes against a storage. A fast
 * hash's rate is looked up; a slow hash's is worked out from its own
 * parameters and the attacker's reference figure: bcrypt halves with each
 * step of cost, PBKDF2 falls in proportion to its iterations, scrypt with
 * N to the power 1.4 and with r and p, and Argon2id on a graphics card is
 * bounded by memory bandwidth, about 0.907 x bandwidth / ((3 passes - 1)
 * x memory). Lanes are left out: on a card the memory traffic is the same.
 */
final class GuessRateCalculator
{
    /** The memory and passes of the Argon2id rate measured on the laptop. */
    private const int MEASURED_ARGON2ID_MEMORY_KIB = 65536;
    private const int MEASURED_ARGON2ID_PASSES = 4;

    /** The rate `$attacker` guesses at against `$storage`; a sign-in attacker needs none. */
    public static function rate(
        ?PasswordStorage $storage,
        Attacker $attacker,
    ): GuessRate {
        $signIn = AttackRates::figure(attacker: $attacker, name: 'rate');
        if ($signIn !== null) {
            return new GuessRate(
                guessesPerSecond: $signIn->value,
                method: GuessRateMethod::SIGN_IN_LIMIT,
                figures: [$signIn],
            );
        }
        return match (true) {
            $storage === null => throw new InvalidArgumentException(
                message: "the attacker {$attacker->value} guesses at a stolen table, so the storage is needed",
            ),
            $storage instanceof FastHashStorage => self::fastHash(
                storage: $storage,
                attacker: $attacker,
            ),
            $storage instanceof BcryptStorage => self::bcrypt(
                storage: $storage,
                attacker: $attacker,
            ),
            $storage instanceof Pbkdf2Sha256Storage => self::pbkdf2(
                storage: $storage,
                attacker: $attacker,
            ),
            $storage instanceof ScryptStorage => self::scrypt(
                storage: $storage,
                attacker: $attacker,
            ),
            $storage instanceof Argon2idStorage => self::argon2id(
                storage: $storage,
                attacker: $attacker,
            ),
            default => throw new LogicException(
                message: 'ZanEntropy knows no rate for the storage '
                    . $storage::class,
            ),
        };
    }

    private static function fastHash(
        FastHashStorage $storage,
        Attacker $attacker,
    ): GuessRate {
        $rate = self::figure(attacker: $attacker, name: $storage->hash->value);
        return new GuessRate(
            guessesPerSecond: $rate->value,
            method: GuessRateMethod::FAST_HASH_LOOKED_UP,
            figures: [$rate],
        );
    }

    private static function bcrypt(
        BcryptStorage $storage,
        Attacker $attacker,
    ): GuessRate {
        $cost5 = self::figure(attacker: $attacker, name: 'bcrypt_cost5');
        return new GuessRate(
            guessesPerSecond: $cost5->value * (2 ** (5 - $storage->cost)),
            method: GuessRateMethod::BCRYPT_FROM_COST_5,
            figures: [$cost5],
        );
    }

    private static function pbkdf2(
        Pbkdf2Sha256Storage $storage,
        Attacker $attacker,
    ): GuessRate {
        $thousand = self::figure(
            attacker: $attacker,
            name: 'pbkdf2_sha256_1000',
        );
        return new GuessRate(
            guessesPerSecond: ($thousand->value * 1000) / $storage->iterations,
            method: GuessRateMethod::PBKDF2_FROM_1000_ITERATIONS,
            figures: [$thousand],
        );
    }

    private static function scrypt(
        ScryptStorage $storage,
        Attacker $attacker,
    ): GuessRate {
        $reference = self::figure(
            attacker: $attacker,
            name: 'scrypt_16384_8_1',
        );
        $exponent = AttackRates::constant(name: 'scrypt_n_exponent');
        return new GuessRate(
            guessesPerSecond: (
                $reference->value
                * (
                    (16384 / $storage->costN)
                    ** $exponent->value
                )
                * (8 / $storage->blockSizeR)
            )
                / $storage->parallelismP,
            method: GuessRateMethod::SCRYPT_FROM_16384_8_1,
            figures: [$reference, $exponent],
        );
    }

    private static function argon2id(
        Argon2idStorage $storage,
        Attacker $attacker,
    ): GuessRate {
        $memory = $storage->memoryKib;
        $passes = $storage->passes;
        $measured = AttackRates::figure(
            attacker: $attacker,
            name: 'argon2id_65536_4',
        );
        if ($measured !== null) {
            return new GuessRate(
                guessesPerSecond: (
                    $measured->value * (
                        (
                            (
                                3
                                * self::MEASURED_ARGON2ID_PASSES
                            ) - 1
                        )
                        * self::MEASURED_ARGON2ID_MEMORY_KIB
                    )
                )
                    / (
                        ((3 * $passes) - 1)
                        * $memory
                    ),
                method: GuessRateMethod::ARGON2ID_FROM_MEASURED_RATE,
                figures: [$measured],
            );
        }
        $bandwidth = self::figure(attacker: $attacker, name: 'bandwidth');
        $k = AttackRates::constant(name: 'argon2id_k');
        $perDevice =
            ($k->value * $bandwidth->value)
            / (
                ((3 * $passes) - 1)
                * $memory
                * 1024
            );
        $devices = AttackRates::devices(attacker: $attacker)
            ?? throw new RuntimeException(
                message: "ZanEntropy has no count of devices for {$attacker->value}",
            );
        return new GuessRate(
            guessesPerSecond: $perDevice * $devices,
            method: GuessRateMethod::ARGON2ID_FROM_MEMORY_BANDWIDTH,
            figures: [$bandwidth, $k],
        );
    }

    private static function figure(
        Attacker $attacker,
        string $name,
    ): AttackFigure {
        return (
            AttackRates::figure(attacker: $attacker, name: $name)
                ?? throw new RuntimeException(
                    message: "ZanEntropy has no {$name} figure for {$attacker->value}",
                )
        );
    }
}
