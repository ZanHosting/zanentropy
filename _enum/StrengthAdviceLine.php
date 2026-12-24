<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Parts;
use ZanHosting\ZanLingo\_attribute\Placeholders;
use ZanHosting\ZanLingo\_enum\LocalizedStringPart;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/** Wrapper templates used by StrengthJudgment::lines() so forms, APIs, and assistants format multi-line password advice consistently across languages. */
#[PackageTexts(ZanEntropy::class), Parts([LocalizedStringPart::TEXT])]
enum StrengthAdviceLine implements LocalizedString
{
    /** Wraps the actionable suggestion line with its localized "Suggestion:" prefix. */
    #[Placeholders(StrengthAdviceLinePlaceholder::SUGGESTION)]
    case SUGGESTION;
}
