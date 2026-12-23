<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * How a passphrase's words are capitalized. Because this is a public caller
 * setting, it adds no entropy.
 */
enum PassphraseCapitals
{
    case NONE;
    case FIRST_WORD;
    case EACH_WORD;
    case ALL_LETTERS;
}
