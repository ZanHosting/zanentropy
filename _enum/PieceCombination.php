<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Strategy used to combine piece costs into a total measurement.
 *
 * @internal
 */
enum PieceCombination
{
    /** Empty string (no characters). */
    case EMPTY;
    /** Product of piece guesses including boundary-ambiguity overhead. */
    case PRODUCT;
    /** All words drawn from the same frequency tier of the wordlist. */
    case WORDS_FROM_ONE_TIER;
    /** Exact cost of the generator's passphrase recipe. */
    case PASSPHRASE_RECIPE;
}
