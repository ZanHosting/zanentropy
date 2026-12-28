<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Modeling family chosen by a measurement. Because an attacker does not know
 * whether a secret came from a user or the generator's passphrase recipe,
 * each family carries a 1-bit overhead (half the search budget).
 *
 * @internal
 */
enum DescriptionFamily
{
    /** Secret built from user-chosen pieces. */
    case COMPOSED;
    /** Generator's passphrase recipe, priced exactly. */
    case PASSPHRASE_RECIPE;
}
