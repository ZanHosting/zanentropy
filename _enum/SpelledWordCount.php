<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Parts;
use ZanHosting\ZanLingo\_enum\LocalizedStringPart;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * A number of words from two to ten, written as a word in the advice
 * (StrengthAdvicePlaceholder::NUMBER_OF_WORDS), in the form the
 * number takes beside the word for words, such as Portuguese "duas palavras".
 * One is never written with it: a counted text's form for one has
 * its own words. Above ten the advice writes digits.
 */
#[PackageTexts(ZanEntropy::class), Parts([LocalizedStringPart::TEXT])]
enum SpelledWordCount: int implements LocalizedString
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
