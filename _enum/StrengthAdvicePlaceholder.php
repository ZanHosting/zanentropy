<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanLingo\_dto\PlaceholderValue;
use ZanHosting\ZanLingo\_interface\LocalizedString;
use ZanHosting\ZanLingo\_interface\PlaceholderName;

/**
 * The brackets ZanEntropy's counted advice takes beside `{count}`: the
 * same number as the advice writes it, a word from two to ten
 * (SpelledWordCount, SpelledCharacterCount) and digits above that.
 */
enum StrengthAdvicePlaceholder: string implements PlaceholderName
{
    /** How many words, written as a word from two to ten, in the form it takes with the word for words. */
    case NUMBER_OF_WORDS = 'number_of_words';
    /** How many characters, written as a word from two to ten, in the form it takes with the word for characters. */
    case NUMBER_OF_CHARACTERS = 'number_of_characters';

    /** This bracket holding `$count`: its word from two to ten, else its digits written the reader's way. */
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
