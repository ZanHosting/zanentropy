<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Wordlist ordering that produced a word's cost (the cheaper of the two attacker orders is kept).
 *
 * @internal
 */
enum WordCostSource
{
    /** Ranked by frequency as a full leaked password. */
    case PASSWORD_USE;
    /** Ranked by frequency in books (for words) or census data (for names). */
    case BOOKS_OR_CENSUS;
}
