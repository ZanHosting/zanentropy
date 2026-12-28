<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Identifies which letters of a piece are capitalized, matching common habits.
 *
 * @internal
 */
enum CapitalPattern
{
    /** No capitals. */
    case LOWER_CASE;
    /** The first character is a capital, and no other letter is. */
    case FIRST_LETTER;
    /** Every letter is a capital (and there are at least two). */
    case ALL_LETTERS;
    /** Every letter but the first is a capital ("pASSWORD"). */
    case ALL_BUT_FIRST;
    /** Only the last letter is a capital. */
    case LAST_LETTER;
    /** Capitals and small letters take turns. */
    case ALTERNATING;
    /** Any other choice of capitals. */
    case OTHER;
}
