<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanLingo\_dto\PlaceholderValue;
use ZanHosting\ZanLingo\_interface\LocalizedString;
use ZanHosting\ZanLingo\_interface\PlaceholderName;

/**
 * Extra placeholders accepted by ZanEntropy's counted advice templates
 * alongside `{count}`: spells out 2–10 via SpelledWordCount /
 * SpelledCharacterCount, and formats numbers above 10 as locale-aware digits.
 *
 * @internal
 */
enum StrengthAdvicePlaceholder: string implements PlaceholderName
{
    /** Word count spelled out for 2–10, agreeing with the word for "words". */
    case NUMBER_OF_WORDS = 'number_of_words';
    /** Character count spelled out for 2–10, agreeing with the word for "characters". */
    case NUMBER_OF_CHARACTERS = 'number_of_characters';

    /** Renders `$count` for this placeholder: spelled out for 2–10, or localized digits above 10. */
    public function holding(int $count): PlaceholderValue
    {
        $spelled = match ($this) {
            self::NUMBER_OF_WORDS => SpelledWordCount::tryFrom(value: $count),
            self::NUMBER_OF_CHARACTERS => SpelledCharacterCount::tryFrom(
                value: $count,
            ),
        };
        return new PlaceholderValue(
            placeholder: $this,
            value: $spelled instanceof LocalizedString ? $spelled : $count,
        );
    }
}
