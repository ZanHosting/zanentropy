<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Parts;
use ZanHosting\ZanLingo\_enum\LocalizedStringPart;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * A number of characters from two to ten, written as a word in the advice
 * (StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS), in the form the
 * number takes beside the word for characters, such as Portuguese "dois caracteres".
 * One is never written with it: a counted text's form for one has
 * its own words. Above ten the advice writes digits.
 */
#[PackageTexts(ZanEntropy::class), Parts([LocalizedStringPart::TEXT])]
enum SpelledCharacterCount: int implements LocalizedString
{
    case TWO = 2;
    case THREE = 3;
    case FOUR = 4;
    case FIVE = 5;
    case SIX = 6;
    case SEVEN = 7;
    case EIGHT = 8;
    case NINE = 9;
    case TEN = 10;
}
