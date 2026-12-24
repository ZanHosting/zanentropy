<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanLingo\_dto\LocalizedSentences;
use ZanHosting\ZanLingo\_dto\LocalizedText;
use ZanHosting\ZanLingo\_dto\PlaceholderValue;
use ZanHosting\ZanLingo\_interface\LocalizedString;
use ZanHosting\ZanLingo\_interface\PlaceholderName;

/** Placeholders used by StrengthAdviceLine templates. */
enum StrengthAdviceLinePlaceholder: string implements PlaceholderName
{
    /** The localized suggestion sentences to place after the prefix. */
    case SUGGESTION = 'suggestion';

    /** Wraps `$value` for substitution into this placeholder in the same language as the surrounding line. */
    public function holding(
        LocalizedString|LocalizedText|LocalizedSentences $value,
    ): PlaceholderValue {
        return new PlaceholderValue(placeholder: $this, value: $value);
    }
}
