<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** How characters nothing else explains are priced: the cheaper of two models. */
enum CharacterModel
{
    /** Every character drawn evenly from an alphabet, counting the smaller alphabets an attacker tries first. */
    case ALPHABET;
    /** Letters priced by how often each follows the one before it in English words. */
    case LETTER_PAIRS;
}
