<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * How the words of a passphrase are capitalised: the caller's public
 * setting, so it adds no strength.
 */
enum PassphraseCapitals
{
    case NONE;
    case FIRST_WORD;
    case EACH_WORD;
    case ALL_LETTERS;
}
