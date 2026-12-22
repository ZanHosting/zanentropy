<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\Counted;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Parts;
use ZanHosting\ZanLingo\_attribute\Placeholders;
use ZanHosting\ZanLingo\_enum\LocalizedStringPart;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * What ZanEntropy says about a string judged against a use, each a whole
 * sentence a person reads under the field where they choose it: first
 * whether it is strong enough, then what makes it weak, then what would
 * help when it is not strong enough. What would help is enough for the
 * use's gate with a margin, so a person who follows it by hand passes,
 * and never asks for fewer words than the person typed. A count from two
 * to ten is written as a word (StrengthAdvicePlaceholder);
 * StrengthAdviceItem::text() fills it.
 */
#[PackageTexts(ZanEntropy::class), Parts([LocalizedStringPart::TEXT])]
enum StrengthAdvice implements LocalizedString
{
    // Whether it is strong enough.
    case STRONG_ENOUGH;
    case NOT_STRONG_ENOUGH;
    // What makes it weak.
    case KNOWN_PASSWORD;
    case CONTAINS_KNOWN_PASSWORD;
    case VERY_COMMON_WORD;
    case CONTAINS_PERSONAL_WORD;
    case LOOK_ALIKES_ADD_LITTLE;
    case CAPITALS_ADD_LITTLE;
    case REVERSED_WORD_ADDS_LITTLE;
    case MISSPELLING_ADDS_LITTLE;
    case DATES_ARE_GUESSED;
    case KEYBOARD_PATTERN;
    case REPEATS_ADD_LITTLE;
    case SEQUENCE;
    case COMMON_PHRASE;
    // What would help.
    /** The count is how many more words the passphrase needs, also written in its {number_of_words}. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case ADD_WORDS;
    /** The count is how many more random characters the string needs, also written in its {number_of_characters}. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS)]
    case ADD_RANDOM_CHARACTERS;
    /** For words the person chose, where they can see at least as many as the generator needs here: the same number of words, picked at random, would pass. */
    case CHOOSE_WORDS_AT_RANDOM;
    /** The count is how many words, picked at random, the generator's passphrase needs here, never fewer than any reading of the string finds; also written in its {number_of_words}. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case USE_GENERATED_PASSPHRASE;
    /** As USE_GENERATED_PASSPHRASE, for a passphrase that also needs a number from 0 to 99 on one of its words. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case USE_GENERATED_PASSPHRASE_WITH_NUMBER;
    /** The count is how many random characters the generator's password would need here, where no passphrase of up to ten words is enough; also written in its {number_of_characters}. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS)]
    case USE_GENERATED_PASSWORD;
}
