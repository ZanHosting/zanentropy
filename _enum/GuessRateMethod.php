<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** How a rate of guesses a second was reached for a storage and an attacker. */
enum GuessRateMethod
{
    /** The caller gave the rate. */
    case GIVEN_BY_CALLER;
    /** A sign-in page's limit, whatever the storage. */
    case SIGN_IN_LIMIT;
    /** A fast hash's rate on that hardware, looked up. */
    case FAST_HASH_LOOKED_UP;
    /** bcrypt: the rate at cost 5, halved with each step of cost. */
    case BCRYPT_FROM_COST_5;
    /** PBKDF2-SHA256: the rate at 1,000 iterations, in proportion to the iterations. */
    case PBKDF2_FROM_1000_ITERATIONS;
    /** scrypt: the rate at N 16384, r 8, p 1, scaled by N to the power 1.4, by r and by p. */
    case SCRYPT_FROM_16384_8_1;
    /** Argon2id: the rate measured at 64 MiB and 4 passes, scaled by (3 passes - 1) times the memory. */
    case ARGON2ID_FROM_MEASURED_RATE;
    /** Argon2id on graphics cards: bounded by memory bandwidth, k x bandwidth / ((3 passes - 1) x memory), times the cards. */
    case ARGON2ID_FROM_MEMORY_BANDWIDTH;
}
