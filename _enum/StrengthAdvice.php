<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\Counted;
use ZanHosting\ZanLingo\_attribute\Kinds;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Placeholders;
use ZanHosting\ZanLingo\_enum\LocalizedStringKind;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * User-facing advice sentences returned by ZanEntropy when judging a secret
 * against a requirement: first the verdict, then identified weaknesses, and
 * finally actionable suggestions (sized with margin so following them passes
 * manually, and never recommending fewer words than the user typed). Counts
 * from 2 to 10 are spelled out via StrengthAdvicePlaceholder in
 * StrengthAdviceItem::text(). Cases can be added in any version, so a
 * `match` on them needs a default.
 */
#[PackageTexts(ZanEntropy::class), Kinds([LocalizedStringKind::TEXT])]
enum StrengthAdvice implements LocalizedString
{
    // Verdict.
    case STRONG_ENOUGH;
    case NOT_STRONG_ENOUGH;
    // Weaknesses found.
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
    // Actionable suggestions.
    /** `$count` is how many additional words the passphrase needs (also fills `{number_of_words}`). */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case ADD_WORDS;
    /** `$count` is how many additional random characters are needed (also fills `{number_of_characters}`). */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS)]
    case ADD_RANDOM_CHARACTERS;
    /** Shown for user-chosen words when at least as many are present as a generated passphrase needs: the same number of words, picked at random, would pass. */
    case CHOOSE_WORDS_AT_RANDOM;
    /** `$count` is the number of random words needed (never fewer than detected in the input; also fills `{number_of_words}`). */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case USE_GENERATED_PASSPHRASE;
    /** Same as USE_GENERATED_PASSPHRASE, for passphrases that also include a random number (0–99) on one word. */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_WORDS)]
    case USE_GENERATED_PASSPHRASE_WITH_NUMBER;
    /** `$count` is the random password length needed when no passphrase of up to 10 words suffices (also fills `{number_of_characters}`). */
    #[Counted, Placeholders(StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS)]
    case USE_GENERATED_PASSWORD;

    /** Returns true for actionable suggestions (shown on the second line by StrengthJudgment::lines()), and false for verdicts and weaknesses. */
    public function isSuggestion(): bool
    {
        return match ($this) {
            self::ADD_WORDS,
            self::ADD_RANDOM_CHARACTERS,
            self::CHOOSE_WORDS_AT_RANDOM,
            self::USE_GENERATED_PASSPHRASE,
            self::USE_GENERATED_PASSPHRASE_WITH_NUMBER,
            self::USE_GENERATED_PASSWORD,
                => true,
            self::STRONG_ENOUGH,
            self::NOT_STRONG_ENOUGH,
            self::KNOWN_PASSWORD,
            self::CONTAINS_KNOWN_PASSWORD,
            self::VERY_COMMON_WORD,
            self::CONTAINS_PERSONAL_WORD,
            self::LOOK_ALIKES_ADD_LITTLE,
            self::CAPITALS_ADD_LITTLE,
            self::REVERSED_WORD_ADDS_LITTLE,
            self::MISSPELLING_ADDS_LITTLE,
            self::DATES_ARE_GUESSED,
            self::KEYBOARD_PATTERN,
            self::REPEATS_ADD_LITTLE,
            self::SEQUENCE,
            self::COMMON_PHRASE,
                => false,
        };
    }
}
