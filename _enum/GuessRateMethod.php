<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Method used to derive the guesses-per-second rate for a storage and attacker pair.
 *
 * @internal
 */
enum GuessRateMethod
{
    /** Caller-provided rate override. */
    case GIVEN_BY_CALLER;
    /** Online sign-in rate limit (independent of storage). */
    case SIGN_IN_LIMIT;
    /** Direct lookup for a fast hash on the attacker's hardware. */
    case FAST_HASH_LOOKED_UP;
    /** bcrypt: rate at cost 5, halved for each increment in cost. */
    case BCRYPT_FROM_COST_5;
    /** PBKDF2-SHA256: rate at 1,000 iterations, divided in proportion to the iteration count. */
    case PBKDF2_FROM_1000_ITERATIONS;
    /** scrypt: rate at N=16384, r=8, p=1, divided by `(N/16384)^1.4`, by `r/8`, and by `p`. */
    case SCRYPT_FROM_16384_8_1;
    /** Argon2id: rate measured at 64 MiB and 4 passes, divided in proportion to `(3 * passes - 1) * memory`. */
    case ARGON2ID_FROM_MEASURED_RATE;
    /** Argon2id on GPUs: memory-bandwidth bound, `k * bandwidth / ((3 * passes - 1) * memory)` times GPU count. */
    case ARGON2ID_FROM_MEMORY_BANDWIDTH;
}
