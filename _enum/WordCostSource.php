<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** Which order of the words gives a word its cost: the cheaper of the two an attacker may try. */
enum WordCostSource
{
    /** Its place among words ordered by how often each was a whole leaked password. */
    case PASSWORD_USE;
    /** Its place among words ordered by how often books use it, or names by the census. */
    case BOOKS_OR_CENSUS;
}
