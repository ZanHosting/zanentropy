<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\Kinds;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_enum\LocalizedStringKind;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * Numbers 2 through 10 spelled out for `StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS`
 * using the grammatical form that agrees with the word for "characters" (for
 * example, Portuguese "dois caracteres"). One is never written here, because
 * the text's singular form has its own wording; counts above 10 use digits.
 *
 * @internal
 */
#[PackageTexts(ZanEntropy::class), Kinds([LocalizedStringKind::TEXT])]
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
