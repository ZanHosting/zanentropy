<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Pricing model for characters not explained by another pattern (the cheaper of the two is chosen).
 *
 * @internal
 */
enum CharacterModel
{
    /** Uniform draw from the smallest covering alphabet, counting smaller alphabets tried earlier. */
    case ALPHABET;
    /** Letters priced by English bigram transition frequencies. */
    case LETTER_PAIRS;
}
