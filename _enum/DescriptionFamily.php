<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Which kind of description a measurement chose. An attacker does not
 * know whether a string was made by the generator's recipe or by a
 * person, so each family gets half the effort (one bit).
 */
enum DescriptionFamily
{
    /** Pieces a person builds a string from. */
    case COMPOSED;
    /** The generator's passphrase recipe, priced exactly. */
    case PASSPHRASE_RECIPE;
}
