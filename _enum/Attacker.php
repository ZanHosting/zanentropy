<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Who guesses, weakest first. The two sign-in attackers guess through a
 * page that limits tries, so how the secret is stored does not matter;
 * the others hold a stolen table and guess as fast as their hardware
 * hashes. The value is the attacker's key in the attack rates.
 */
enum Attacker: string
{
    /** Through a sign-in page that limits tries hard: about 5 a second. */
    case SIGN_IN_LIMITED_HARD = 'signin_limited_hard';
    /** Through a sign-in page that limits tries lightly: about 100 a second. */
    case SIGN_IN_LIMITED_LIGHTLY = 'signin_limited_lightly';
    /** A laptop: an Apple M5 Pro MacBook (2026), measured by us. */
    case LAPTOP = 'laptop';
    /** A mid-range gaming graphics card: an NVIDIA RTX 4070 SUPER (2024). */
    case MID_RANGE_GAMING_GPU = 'gpu_mid';
    /** The top consumer graphics card: an NVIDIA RTX 5090 (2025). */
    case TOP_CONSUMER_GPU = 'gpu_top';
    /** A server with eight data-center GPUs: eight NVIDIA H200 (2024). */
    case SERVER_OF_EIGHT_DATA_CENTER_GPUS = 'server_8gpu';
    /** A data center of 550,000 data-center GPUs (2026). */
    case DATA_CENTER_OF_GPUS = 'datacenter';

    /** Whether the attacker guesses through a sign-in page rather than at a stolen table. */
    public function guessesThroughSignIn(): bool
    {
        return (
            $this === self::SIGN_IN_LIMITED_HARD
                || $this
                === self::SIGN_IN_LIMITED_LIGHTLY
        );
    }
}
