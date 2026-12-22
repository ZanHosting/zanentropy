<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** How a measurement's pieces were priced together. */
enum PieceCombination
{
    /** No characters. */
    case EMPTY;
    /** The product of the pieces' guesses, with what not knowing where they divide costs. */
    case PRODUCT;
    /** Every word drawn from one tier of the list, as an attacker who joins words from its top would. */
    case WORDS_FROM_ONE_TIER;
    /** The generator's passphrase recipe. */
    case PASSPHRASE_RECIPE;
}
